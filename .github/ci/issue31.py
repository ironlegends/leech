"""Read-only CLI oracle for a verified disposable Windows PE, to run under the shared job guard.
Usage: verify.py EXE SHA256 (no build, no GUI, no hardware, no real cache).
"""
import hashlib, json, os, pathlib, re, subprocess, sys, tempfile
from datetime import datetime,timezone
q=pathlib.Path(__file__).resolve().parent
exe=pathlib.Path(sys.argv[1]).resolve()
def digest(path): return hashlib.sha256(path.read_bytes()).hexdigest()
if len(sys.argv)!=3 or exe.suffix.lower()!='.exe' or digest(exe)!=sys.argv[2].lower(): raise SystemExit('Expected exact PE + digest')
if not exe.is_relative_to(q) or exe.is_symlink(): raise SystemExit('candidate PE must be staged in the lab')
if not q.is_dir() or q.is_junction(): raise SystemExit('lab path')
root=pathlib.Path(tempfile.mkdtemp(prefix='cli-',dir=q)); w=root/'workspace'; w.mkdir(); profile=root/'private';profile.mkdir()
for name in ('one','two'):
    p=w/name; (p/'.cargo').mkdir(parents=True); (p/'Cargo.toml').write_text('[workspace]'); (p/'.cargo'/'config.toml').write_text('build.target-dir = "../shared-cache"')
for name in ('shared-cache','unrelated-cache'):
    p=w/name;p.mkdir();(p/'CACHEDIR.TAG').write_bytes(b'Signature: 8a477f597d28d172789f06886806bc55')
(w/'unrelated-cache'/'payload').write_bytes(b'contrast')
(w/'one'/'target').mkdir();(w/'one'/'target'/'control').write_bytes(b'x')
out=w/'outside';out.mkdir();(out/'user.txt').write_bytes(b'never a candidate')
env=dict(os.environ,HOME=str(profile),USERPROFILE=str(profile),TMP=str(profile),TEMP=str(profile),LOCALAPPDATA=str(profile),APPDATA=str(profile))
res=[]
def snapshot():return {str(p.relative_to(w)):digest(p) for p in w.rglob('*') if p.is_file()}
def run(label,rust,caches,items=3):
    initial=snapshot()
    a=subprocess.run([str(exe),str(w),'--time'],cwd=root,env=env,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=15,creationflags=subprocess.CREATE_NO_WINDOW|subprocess.BELOW_NORMAL_PRIORITY_CLASS)
    text=a.stdout.decode('utf-8','strict'); assert a.returncode==0 and initial==snapshot() and not a.stderr
    pairs={cat:(int(n),int(k)) for n,k,cat in re.findall(r'(?m)^\s*(\d+) B\t(\d+)\t(Rust builds|App caches)\s*$',text)}
    assert pairs=={'Rust builds':rust,'App caches':caches} and re.search(r'\b0 private,',text) and f'in {items} items' in text, (label,text)
    res.append({'label':label,'stdout':text})
run('two projects share same declared target, counted once',(44,2),(51,1))
(w/'one'/'.cargo'/'config').write_text('[broken')
(w/'two'/'.cargo'/'config.toml').write_text('build.target-dir = "../outside"')
run('invalid preferred legacy and untagged target do not add candidates',(1,1),(94,2))
(w/'one'/'.cargo'/'config').write_text("[build]\ntarget-dir = '../unrelated-cache'")
(w/'two'/'.cargo'/'config.toml').write_text('build.target-dir = "../../out-of-scope"')
run('valid legacy wins; outside path is never a new candidate',(52,2),(43,1))
protected=w/'.hidden';protected.mkdir();(protected/'CACHEDIR.TAG').write_bytes((w/'shared-cache'/'CACHEDIR.TAG').read_bytes())
(w/'one'/'.cargo'/'config').write_text('build.target-dir = "../.hidden"')
run('a protected tagged destination stays App caches',(1,1),(137,3),4)
(root/'receipt.json').write_text(json.dumps({'utc':datetime.now(timezone.utc).isoformat(),'exe':str(exe),'sha':sys.argv[2],'runs':res},indent=2))
print(root/'receipt.json')
