"""Trusted driver. User input is data only; never shell, makefile, plugins or executable."""
import os, json, re, subprocess, pathlib, sys, hashlib, base64, io, zipfile
import urllib.request
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
cipher=AESGCM(base64.b64decode(os.environ.pop("FORGE_AES_KEY"),validate=True))
job=os.environ["JOB_ID"]
if not re.fullmatch(r"[a-f0-9]{32}",job): raise ValueError("invalid job")
root=pathlib.Path(os.environ["RUNNER_TEMP"])/"mirsa-dylib"
root.mkdir(exist_ok=True)
out=root/"private-result"; out.mkdir(exist_ok=True)
log=open(out/"build.log","w",buffering=1)
def run(args):
    log.write("$ "+repr(args)+"\n")
    subprocess.run(args,stdout=log,stderr=subprocess.STDOUT,check=True,timeout=180,env={"PATH":"/usr/bin:/bin:/usr/sbin:/sbin","HOME":str(root),"TMPDIR":str(root)})
def report_stage(stage):
    # Live stage ping to the staging server. Fail-open by design: a dead
    # server or a network hiccup must never fail the build.
    try:
        url = os.environ.get("STAGE_URL")
        if not url: return
        req = urllib.request.Request(url, data=json.dumps({"job_id": job, "stage": stage}).encode(),
                                     headers={"Content-Type": "application/json"}, method="POST")
        urllib.request.urlopen(req, timeout=5).read()
    except Exception:
        pass
try:
    url=os.environ["SOURCE_URL"]
    if not url.startswith("https://"): raise ValueError("HTTPS source URL required")
    report_stage("decrypt")
    with urllib.request.urlopen(urllib.request.Request(url,headers={"User-Agent":"MirsaForge/1.0"}),timeout=30) as response: encrypted=response.read(512100)
    code=cipher.decrypt(encrypted[:12],encrypted[12:],("source:"+job).encode())
    if not 0<len(code)<=512000: raise ValueError("source size")
    lang=os.environ["LANGUAGE"]
    if lang not in ("logos","objc","swift","c"): raise ValueError("language")
    target=os.environ.get("DEPLOYMENT_TARGET","15.0")
    if not re.fullmatch(r"(1[3-9]|2[0-9])\.[0-9]",target): raise ValueError("deployment target must be 13.0 through 29.9")
    text=code.decode("utf8")
    if "#externalMacro" in text or "#plugin" in text: raise ValueError("compiler plugins are not supported")
    sdk=subprocess.check_output(["xcrun","--sdk","iphoneos","--show-sdk-path"],text=True).strip()
    dev=subprocess.check_output(["xcode-select","-p"],text=True).strip()
    theos=str(pathlib.Path(os.environ["RUNNER_TEMP"])/"theos")
    profile=root/"build.sb"
    # deny default, no network, no keychain, no home/checkout/credentials reads.
    reads=["/System","/usr","/bin","/sbin","/Library/Developer",dev,str(pathlib.Path(dev).parent/"SharedFrameworks"),"/private/var/db","/private/etc","/dev/null","/dev/zero","/dev/random","/dev/urandom","/dev/autofs_nowait",str(root),theos]
    profile.write_text('(version 1)(deny default)(allow file-read* (literal "/"))(allow file-map-executable)(allow process-info* (target self))(allow signal (target self))(allow mach-register)(allow mach-priv-host-port)(allow ipc-posix-shm)(allow ipc-posix-sem)(allow process-fork)(allow process-exec)(allow sysctl-read)(allow mach-lookup)(allow file-read-metadata)(allow file-read* '+ ' '.join('(subpath '+json.dumps(p)+')' for p in reads)+')(allow file-write* (subpath '+json.dumps(str(root))+')(literal "/dev/null"))')
    def isolated(args): run(["/usr/bin/sandbox-exec","-f",str(profile)]+args)
    # Fail closed if startup or isolation is broken. Only trusted canary code runs.
    isolated(["/usr/bin/true"])
    probeenv={"PATH":"/usr/bin:/bin","HOME":str(root),"TMPDIR":str(root)}
    sentinel=root.parent/"forge-denied-canary"
    sentinel.write_text("private-canary")
    denied=subprocess.run(["/usr/bin/sandbox-exec","-f",str(profile),"/bin/cat",str(sentinel)],capture_output=True,timeout=5,env=probeenv)
    sentinel.unlink()
    if denied.returncode==0: raise RuntimeError("sandbox file isolation failed")
    network=subprocess.run(["/usr/bin/sandbox-exec","-f",str(profile),"/usr/bin/perl","-MIO::Socket::INET","-e",'my $s=IO::Socket::INET->new(PeerAddr=>"1.1.1.1",PeerPort=>443,Proto=>"tcp",Timeout=>2);exit($s?0:1)'],capture_output=True,timeout=6,env=probeenv)
    if network.returncode==0: raise RuntimeError("sandbox network isolation failed")
    log.write("Sandbox startup, denied private-file read and denied network-connect canaries passed.\n")
    ext={"logos":"xm","objc":"m","swift":"swift","c":"c"}[lang]
    source=root/("Source."+ext); source.write_bytes(code)
    report_stage("assemble")
    if lang=="logos":
        generated=root/"Source.mm"
        # Logos stdout goes to a file, subprocess itself still sandboxed.
        with open(generated,"wb") as f:
            subprocess.run(["/usr/bin/sandbox-exec","-f",str(profile),"/usr/bin/perl",theos+"/bin/logos.pl","-c","generator=internal",str(source)],stdout=f,stderr=log,check=True,timeout=60,env={"PATH":"/usr/bin:/bin","HOME":str(root),"THEOS":theos})
        source=generated
    dylibs=[]
    for arch in ("arm64","arm64e"):
        dest=root/(arch+".dylib")
        common=["-isysroot",sdk,"-arch",arch,"-miphoneos-version-min="+target]
        if lang=="swift":
            args=[dev+"/Toolchains/XcodeDefault.xctoolchain/usr/bin/swiftc","-sdk",sdk,"-target",arch+"-apple-ios"+target,"-emit-library","-module-cache-path",str(root/"ModuleCache"),"-module-name","MirsaUserLibrary",str(source),"-o",str(dest)]
        else:
            args=[dev+"/Toolchains/XcodeDefault.xctoolchain/usr/bin/clang++" if lang=="logos" else dev+"/Toolchains/XcodeDefault.xctoolchain/usr/bin/clang",*common,"-dynamiclib",str(source),"-o",str(dest),"-I"+theos+"/vendor/include","-I"+theos+"/include","-framework","Foundation","-framework","UIKit","-Wl,-install_name,@rpath/MirsaUserLibrary.dylib"]
        isolated(args)
        if lang=="swift": run(["/usr/bin/install_name_tool","-id","@rpath/MirsaUserLibrary.dylib",str(dest)])
        dylibs.append(str(dest))
    fat=root/"MirsaUserLibrary.dylib"
    run(["/usr/bin/lipo","-create",*dylibs,"-output",str(fat)])
    run(["/usr/bin/codesign","-s","-","--force",str(fat)])
    run(["/usr/bin/lipo","-info",str(fat)])
    report_stage("encrypt_upload")
    import shutil
    shutil.copyfile(fat,out/"MirsaUserLibrary.dylib")
    data=fat.read_bytes()
    result={"status":"ready","sha256":hashlib.sha256(data).hexdigest(),"size":len(data),"architectures":["arm64","arm64e"]}
except Exception as e:
    log.write("\nBUILD FAILED "+str(e)+"\n")
    result={"status":"failed","error":str(e)}
(out/"result.json").write_text(json.dumps(result))
log.close()
buffer=io.BytesIO()
with zipfile.ZipFile(buffer,"w",zipfile.ZIP_DEFLATED) as z:
    for file in out.iterdir(): z.write(file,file.name)
nonce=os.urandom(12)
public=pathlib.Path("encrypted-result"); public.mkdir(exist_ok=True)
(public/"result.enc").write_bytes(nonce+cipher.encrypt(nonce,buffer.getvalue(),("result:"+job).encode()))
# Do not write diagnostics, source, names, hashes or compiler output to public stdout.
sys.exit(0 if result["status"]=="ready" else 1)
