import struct
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
class Deob:
    def __init__(self, binpath, idxpath):
        self.mem=open(binpath,'rb').read(); idx=open(idxpath,'rb').read()
        regs=[struct.unpack_from('<II',idx,o) for o in range(0,len(idx),8)]
        self.cum=[];c=0
        for b,l in regs: self.cum.append((c,c+l,b));c+=l
        self.md=Cs(CS_ARCH_X86,CS_MODE_32)
    def off(self,va):
        for s,e,b in self.cum:
            if b<=va<b+(e-s): return s+(va-b)
        return None
    def insn(self,va):
        o=self.off(va)
        return next(self.md.disasm(self.mem[o:o+16],va),None) if o is not None else None
    def trace(self,start,maxn=6000):
        seen=set(); work=[start]; out={}
        JCC={'je','jne','jz','jnz','ja','jae','jb','jbe','jg','jge','jl','jle','jo','jno','js','jns','jp','jnp','jcxz','jecxz'}
        while work:
            va=work.pop()
            while va not in seen and len(out)<maxn:
                ins=self.insn(va)
                if ins is None: break
                seen.add(va); out[va]=ins; m=ins.mnemonic; op=ins.op_str; nxt=ins.address+ins.size
                if m.startswith('ret') or m in('iretd','iret','hlt'): break
                if m=='jmp':
                    if op.startswith('0x'): va=int(op,16); continue
                    break
                if m in JCC:
                    if op.startswith('0x'): work.append(int(op,16))
                    va=nxt; continue
                va=nxt
        return out
    JUNKM={'nop','jo','jno','jg','jle','jl','jge','ja','jbe','jae','jb','js','jns','jp','jnp','je','jne'}
    def clean(self,out,keepjcc=False):
        res=[]
        for va in sorted(out):
            ins=out[va]; m=ins.mnemonic; op=ins.op_str
            if m=='nop': continue
            if m in('mov','xchg') and ', ' in op and op.split(', ')[0]==op.split(', ')[1]: continue
            if m=='jmp': continue
            if not keepjcc and m in self.JUNKM and op.startswith('0x'):
                t=int(op,16)
                if abs(t-va)<0x40: continue   # short pad jcc
            res.append((va,ins))
        return res
