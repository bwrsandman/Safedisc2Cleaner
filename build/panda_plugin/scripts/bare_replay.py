from pathlib import Path
from pandare import Panda

extra = ["-drive", "file=/work/winxp.img,format=raw,if=ide,index=0"]
if Path("/work/shared.img").exists():
    extra += ["-drive", "file=/work/shared.img,format=raw,if=ide,index=1"]
if Path("/work/bw.iso").exists():
    extra += ["-drive", "file=/work/bw.iso,format=raw,if=ide,index=2,media=cdrom,readonly=on"]
extra += ["-vnc", "0.0.0.0:0"]

panda = Panda(arch="i386", mem="2048", os="windows-32-xpsp3", extra_args=extra)
panda.run_replay("/work/run02")
print("REPLAY OK")
