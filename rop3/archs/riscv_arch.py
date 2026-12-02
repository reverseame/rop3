'''
This file is part of rop3 (https://github.com/reverseame/rop3).

rop3 is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

rop3 is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with rop3. If not, see <https://www.gnu.org/licenses/>.
'''

import capstone
import capstone.riscv_const as riscv_const
from rop3.arch import Architecture
from rop3.search import galileo_scan

# ABI register names capstone prints for the integer file (x0 is the hardwired
# zero register and is not a usable destination, so it is excluded).
REGS: frozenset[str] = frozenset({
    'ra', 'sp', 'gp', 'tp',
    't0', 't1', 't2', 't3', 't4', 't5', 't6',
    's0', 'fp', 's1', 's2', 's3', 's4', 's5', 's6',
    's7', 's8', 's9', 's10', 's11',
    'a0', 'a1', 'a2', 'a3', 'a4', 'a5', 'a6', 'a7',
})

# Unconditional transfers. `ret`/`jr`/`jalr` are indirect (register targets);
# `j`/`jal` are direct. `ret` (capstone's spelling of `jalr x0, 0(ra)`) is
# listed so an *intermediate* return splits a JOP/ropblock gadget, mirroring
# x86 and AArch64 (which include their own return here). Compressed variants
# share the same printed mnemonics.
UNCONDITIONAL_BRANCH_MNEMONICS: tuple[str, ...] = (
    'ret',
    'j', 'jal', 'jalr', 'jr',
    'c.j', 'c.jal', 'c.jalr', 'c.jr',
)

# Indirect branches usable as JOP terminations (a `ret` is handled as ROP).
JOP_TERMINATION_MNEMONICS: tuple[str, ...] = (
    'jr', 'jalr', 'c.jr', 'c.jalr',
)

CONDITIONAL_BRANCH_MNEMONICS: tuple[str, ...] = (
    'beq', 'bne', 'blt', 'bge', 'bltu', 'bgeu',
    'beqz', 'bnez', 'blez', 'bgez', 'bltz', 'bgtz',
    'c.beqz', 'c.bnez',
)

# Store instructions: their first operand is the source register (rs2), not a
# destination -- they write memory, not a register.
STORE_MNEMONICS: tuple[str, ...] = (
    'sb', 'sh', 'sw', 'sd',
    'fsb', 'fsh', 'fsw', 'fsd', 'fsq',
    'c.sw', 'c.sd', 'c.swsp', 'c.sdsp',
    'c.fsw', 'c.fsd', 'c.fswsp', 'c.fsdsp',
)

# Instructions whose first register operand is read, not written -- so they
# have no destination register in operand 0. Everything else that has a leading
# register operand writes it (rd is always the first operand on RISC-V).
NON_WRITING_MNEMONICS: frozenset[str] = frozenset(
    STORE_MNEMONICS + CONDITIONAL_BRANCH_MNEMONICS
    + ('jr', 'c.jr', 'ret', 'c.jalr')
)

# Integer loads. A RISC-V ROP gadget must reload ra (x1) from the stack before
# `ret`; the canonical restore is `ld ra, off(sp)` (or compressed `c.ldsp`).
LOAD_MNEMONICS: frozenset[str] = frozenset({
    'ld', 'lw', 'lwu', 'lh', 'lhu', 'lb', 'lbu',
    'c.ldsp', 'c.lwsp', 'c.ld', 'c.lw',
})

# These compressed instructions fuse rd and rs1 into their first operand.
_COMPRESSED_READ_MODIFY_WRITE = frozenset({
    'c.addi', 'c.addiw', 'c.addi16sp', 'c.slli', 'c.srli', 'c.srai',
    'c.andi', 'c.sub', 'c.subw', 'c.xor', 'c.or', 'c.and', 'c.add', 'c.addw',
})


class RISCV_Architecture(Architecture):
    '''
    RISC-V RV64, with compressed decoding and 2-byte candidate starts by
    default. ELF loaders explicitly select compression from EF_RISCV_RVC.
    '''

    def __init__(self, compressed: bool = True):
        self._compressed = bool(compressed)

    def scan_name(self, ropblock=False, framed=True) -> str:
        # Every aligned candidate start is tried, including starts inside a
        # 32-bit instruction when the compressed extension is enabled.
        if ropblock:
            return 'ropblock'
        return 'framed galileo' if framed else 'galileo'

    @property
    def parallelizable(self) -> bool:
        # Framed scans run serially; worker framing is not part of this API.
        return False

    @property
    def default_depth(self) -> int:
        # A framed ROP gadget needs at least `ld ra, off(sp) ; ret` (8 bytes);
        # real epilogues run longer. Give ~6 base instructions of room (more
        # when compressed) so the default finds real gadgets.
        return 24

    def scan(self, opcodes, base_vaddr, depth, disasm, is_valid_gadget,
             terminations=None, accept_candidate=None, accept_match=None,
             framed=True, ropblock=False, accept_decodes=None):
        # Mixed-width instructions can hide gadgets at halfword starts inside
        # the intended stream. Anchor on byte patterns and try every legal start.
        if ropblock:
            yield from self._ropblock_scan(opcodes, base_vaddr, depth, disasm,
                                           accept_candidate=accept_candidate,
                                           accept_decodes=accept_decodes)
            return
        if terminations is None:
            terminations = self.get_rop_terminations() + self.get_jop_terminations()
        yield from galileo_scan(
            opcodes, base_vaddr, terminations, depth, self.alignment, disasm,
            is_valid_gadget, accept_match=accept_match,
            restores_return_address=self.restores_return_address,
            is_return=self.is_return if framed else None,
            return_prologue=self.return_prologue_index,
            accept_candidate=accept_candidate)

    @property
    def compressed(self) -> bool:
        ''' Whether C-extension instruction decoding is enabled. '''
        return self._compressed

    @property
    def name(self) -> str:
        return 'RISC-V RV64' + (' (compressed)' if self._compressed else '')

    # --- Byte-level gadget terminations -------------------------------------

    def get_rop_terminations(self, **kwargs):
        # `ret` is the canonical return, encoded as `jalr x0, 0(ra)` (0x00008067)
        # or, with the C extension, `c.jr ra` (0x8082).
        ret = [{'bytes': b'\x67\x80\x00\x00', 'size': 4}]      # jalr x0, 0(ra)
        if self._compressed:
            ret.append({'bytes': b'\x82\x80', 'size': 2})     # c.jr ra
        return ret

    def get_jop_terminations(self):
        # `jalr rd, imm(rs1)` has opcode 0b1100111 (0x67) in the low 7 bits, so
        # its first byte is 0x67 or 0xe7 (rd bit 0 sits at bit 7). The candidate
        # is re-validated after disassembly, so a broad match is safe.
        ret = [{'bytes': b'[\x67\xe7][\x00-\xff]{3}', 'size': 4}]
        if self._compressed:
            # c.jr/c.jalr rs1: bits[15:13]=100, bits[6:2]=0, bits[1:0]=10.
            ret.append({'bytes': b'[\x02\x82][\x80-\x9f]', 'size': 2})
        return ret

    def get_ropblock_terminations(self):
        ''' Byte-regex anchors for the abstract-gadget (ropblock) terminators so
            the search finds them with one overlapping scan instead of decoding
            at every 2-byte offset. is_pc_reg_write accepts ret / jr / c.jr --
            all `jalr`/`c.jr` encodings -- so the JOP indirect-branch patterns
            already cover them exactly; over-matching forms (linking calls,
            offset jumps) are dropped by the is_terminator(last) re-check in
            backwards_framed_search, as get_jop_terminations documents.

            The per-length backward re-decode in backwards_framed_search is kept
            (no linear-window shortcut): with the C extension, 2-byte alignment
            admits non-canonical gadgets that a single intended-stream pass would
            miss, so -- like x86 -- every start offset must still be tried. '''
        return self.get_jop_terminations()

    # --- Mnemonic classification --------------------------------------------

    @property
    def rop_termination_mnemonics(self) -> tuple[str, ...]:
        return ('ret',)

    def _terminates_rop(self, insn, terminations) -> bool:
        # The canonical return is `ret` (jalr x0, 0(ra)). Capstone renders the
        # compressed form `c.jr ra` under its own mnemonic, so recognize it by
        # its target register; other `c.jr <rs>` are plain indirect jumps.
        if insn.mnemonic == 'ret':
            return True
        return insn.mnemonic == 'c.jr' and insn.op_str.strip() == 'ra'

    @property
    def jop_termination_mnemonics(self) -> tuple[str, ...]:
        return JOP_TERMINATION_MNEMONICS

    @property
    def unconditional_branch_mnemonics(self) -> tuple[str, ...]:
        return UNCONDITIONAL_BRANCH_MNEMONICS

    @property
    def conditional_branch_mnemonics(self) -> tuple[str, ...]:
        return CONDITIONAL_BRANCH_MNEMONICS

    # --- Capstone / ABI descriptors -----------------------------------------

    @property
    def arch(self):
        return capstone.CS_ARCH_RISCV

    @property
    def mode(self):
        mode = capstone.CS_MODE_RISCV64
        if self._compressed:
            mode |= capstone.CS_MODE_RISCVC
        return mode

    @property
    def address_size(self) -> int:
        return 8

    @property
    def alignment(self) -> int:
        # Base ISA instructions are 4-byte aligned; the C extension allows
        # 2-byte alignment.
        return 2 if self._compressed else 4

    @property
    def op_reg(self):
        return riscv_const.RISCV_OP_REG

    @property
    def op_mem(self):
        return riscv_const.RISCV_OP_MEM

    @property
    def op_imm(self):
        return riscv_const.RISCV_OP_IMM

    @property
    def sp(self) -> str:
        return 'sp'

    @property
    def bp(self) -> str:
        # RISC-V has no dedicated frame pointer; s0 (x8) is used by convention.
        return 's0'

    def is_valid_abstract_reg(self, name: str | int) -> bool:
        return str(name) in REGS and not self.is_stack_pointer(name)

    def is_return(self, insn) -> bool:
        ''' Whether `insn` is a return (`ret` / `c.jr ra`). Drives the framed
            scan's requirement that ROP gadgets restore ra from the stack. '''
        return self._terminates_rop(insn, self.rop_termination_mnemonics)

    def restores_return_address(self, insn) -> bool:
        ''' The frame load on RISC-V is the ra restore. '''
        return self.is_ra_load(insn)

    def is_ra_load(self, insn) -> bool:
        ''' Whether `insn` loads ra (x1) from the stack, e.g. `ld ra, off(sp)`
            or `c.ldsp ra, off`. Capstone renders the base sp either as a memory
            operand's base (`ld`) or as a bare register operand (`c.ldsp`). '''
        if self.base_mnemonic(insn.mnemonic) not in LOAD_MNEMONICS:
            return False
        ops = insn.operands
        if not ops or ops[0].type != self.op_reg or insn.reg_name(ops[0].reg) != 'ra':
            return False
        for op in ops[1:]:
            if op.type == self.op_mem and insn.reg_name(op.mem.base) == 'sp':
                return True
            if op.type == self.op_reg and insn.reg_name(op.reg) == 'sp':
                return True
        return False

    def written_registers(self, insn) -> set:
        # Capstone omits the implicit link destination of `jalr rs1` and
        # `c.jalr rs1`. Read encoded rd for full-width jump/call aliases.
        mnemonic = self.base_mnemonic(insn.mnemonic)
        word = int.from_bytes(insn.bytes, 'little')
        opcode = word & 0x7f
        if insn.size == 4 and opcode in (0x67, 0x6f):
            rd = (word >> 7) & 31
            return {getattr(riscv_const, f'RISCV_REG_X{rd}')} if rd else set()
        if mnemonic in ('c.jalr', 'c.jal'):
            return {riscv_const.RISCV_REG_RA}
        if mnemonic in NON_WRITING_MNEMONICS:
            return set()
        ops = insn.operands
        if ops and ops[0].type == self.op_reg:
            return {ops[0].reg} - {riscv_const.RISCV_REG_ZERO}
        return set()

    def read_registers(self, insn) -> set:
        ''' Explicit sources, memory bases, compressed accumulators and the
            implicit sources hidden by Capstone's jump/return aliases. '''
        mnemonic = self.base_mnemonic(insn.mnemonic)
        word = int.from_bytes(insn.bytes, 'little')
        opcode = word & 0x7f
        if insn.size == 4 and opcode in (0x67, 0x6f):
            rs1 = (word >> 15) & 31 if opcode == 0x67 else 0
            return {getattr(riscv_const, f'RISCV_REG_X{rs1}')} if rs1 else set()
        if mnemonic == 'ret':
            return {riscv_const.RISCV_REG_RA}
        ops = insn.operands
        reads = set()
        for index, operand in enumerate(ops):
            if operand.type == self.op_mem:
                reads.add(operand.mem.base)
            elif operand.type == self.op_reg and (
                    index > 0 or mnemonic in NON_WRITING_MNEMONICS
                    or mnemonic in _COMPRESSED_READ_MODIFY_WRITE):
                reads.add(operand.reg)
        return reads - {0, riscv_const.RISCV_REG_ZERO}

    # --- ropblock (abstract-gadget) predicates ------------------------------

    def is_pc_reg_write(self, insn) -> bool:
        # `ret` (jalr x0,0(ra)) and the pure indirect jumps `jr`/`c.jr`; the
        # linking `jalr`/`c.jalr` are calls and excluded.
        return self.base_mnemonic(insn.mnemonic) in ('ret', 'jr', 'c.jr')

    def ropblock_branch_reg(self, insn):
        if self.base_mnemonic(insn.mnemonic) == 'ret':
            return 'ra'
        regs = [op for op in insn.operands if op.type == self.op_reg]
        return insn.reg_name(regs[0].reg) if regs else None

    def is_stack_load(self, insn, reg) -> bool:
        if self.base_mnemonic(insn.mnemonic) not in LOAD_MNEMONICS:
            return False
        ops = insn.operands
        if not ops or ops[0].type != self.op_reg or insn.reg_name(ops[0].reg) != reg:
            return False
        for op in ops[1:]:
            if op.type == self.op_mem and insn.reg_name(op.mem.base) == 'sp':
                return True
            if op.type == self.op_reg and insn.reg_name(op.reg) == 'sp':
                return True
        return False

    def clobbers_reg(self, insn, reg) -> bool:
        # A write that also reads `reg` is an in-place transform (e.g. `addi a0,
        # a0, 8`), not a clobber -- the stack-derived value is preserved, exactly
        # as x86 (`add rax, 8`) and AArch64 handle it. capstone exposes no
        # reg-access for RISC-V, so sources are read off the encoding
        # (_reads_reg): rd is operand 0, the rest are sources.
        # Exception: a value-destroying idiom (`sub/xor rd, rd, rd`,
        # `and rd, rd, zero`, `andi rd, rd, 0`) reads `reg` only incidentally --
        # its result is independent of reg's prior value -- so it IS a clobber.
        if not any(insn.reg_name(rid) == reg for rid in self.written_registers(insn)):
            return False
        if self._destroys_reg_value(insn, reg):
            return True
        return not self._reads_reg(insn, reg)

    def _destroys_reg_value(self, insn, reg) -> bool:
        ''' Whether `insn` writes `reg` with a value independent of its prior
            contents although it nominally reads it: `sub/xor rd, rs1, rs2` with
            every register operand == reg (-> 0), or an AND against the zero
            register / a zero immediate. The compressed forms (`c.sub`, `c.xor`,
            `c.andi`) fuse rd with rs1, so they carry one fewer register operand. '''
        m = self.base_mnemonic(insn.mnemonic)
        if m.startswith('c.'):
            m = m[2:]
        regs = [o for o in insn.operands if o.type == self.op_reg]
        names = [insn.reg_name(o.reg) for o in regs]
        # sub/xor are the only ALU ops where every operand being the same
        # register yields a constant 0 (add doubles, and/or are the identity).
        if m in ('sub', 'xor') and len(names) in (2, 3) and all(n == reg for n in names):
            return True
        if m == 'and' and len(names) >= 2 and names[0] == reg \
                and any(n in ('zero', 'x0') for n in names[1:]):
            return True
        if m == 'andi' and names and names[0] == reg:
            imms = [o for o in insn.operands if o.type == self.op_imm]
            if imms and imms[0].imm == 0:
                return True
        return False

    def _reads_reg(self, insn, reg) -> bool:
        ''' Whether `insn` reads register `reg`, including compressed sources. '''
        return any(insn.reg_name(rid) == reg for rid in self.read_registers(insn))
