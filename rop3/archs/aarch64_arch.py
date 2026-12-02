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
import capstone.arm64_const as arm64_const
from rop3.arch import Architecture
from rop3.search import aligned_scan, framed_linear_search

# ABI register names capstone prints for the 64-bit integer file. xzr (the
# hardwired zero register) is not a usable destination and is excluded.
REGS: frozenset[str] = frozenset(
    {f'x{i}' for i in range(31)} | {'sp', 'lr', 'fp'}
)

# Direct (b/bl) and indirect (br/blr) branches. All split a gadget.
UNCONDITIONAL_BRANCH_MNEMONICS: tuple[str, ...] = (
    'b', 'bl', 'br', 'blr', 'ret'
)

# Indirect branches usable as JOP terminations (a `ret` is handled as ROP).
JOP_TERMINATION_MNEMONICS: tuple[str, ...] = (
    'br', 'blr',
)

CONDITIONAL_BRANCH_MNEMONICS: tuple[str, ...] = (
    'b.eq', 'b.ne', 'b.cs', 'b.hs', 'b.cc', 'b.lo', 'b.mi', 'b.pl',
    'b.vs', 'b.vc', 'b.hi', 'b.ls', 'b.ge', 'b.lt', 'b.gt', 'b.le',
    'b.al', 'b.nv',
    'cbz', 'cbnz', 'tbz', 'tbnz',
)

# First byte of a `RET/BR/BLR Rn`: the register number's low 3 bits sit in bits
# 7:5, so byte 0 is (Rn & 7) << 5.
_RN_LOW = b'[\x00\x20\x40\x60\x80\xa0\xc0\xe0]'


class AArch64_Architecture(Architecture):
    '''
    AArch64 (ARM64). A fixed-width (every instruction is 4 bytes), naturally
    4-byte-aligned ISA, so gadgets can only begin on instruction boundaries and
    the aligned linear-sweep search both suffices and is faster than Galileo
    (see `scan`).
    '''

    def scan_name(self, ropblock=False, framed=True) -> str:
        # Mirror `scan`: --ropblock -> abstract-gadget search; otherwise the
        # aligned linear sweep, gated on the return-address frame unless
        # --no-frame drops it to a plain aligned sweep.
        if ropblock:
            return 'ropblock'
        return 'framed aligned' if framed else 'aligned'

    @property
    def parallelizable(self) -> bool:
        # The linear sweep is single-pass and not chunkable by byte offset.
        return False

    @property
    def default_depth(self) -> int:
        # Fixed 4-byte instructions: allow ~5 of them so multi-instruction
        # gadgets are found, not just a lone `ret`.
        return 20

    def scan(self, opcodes, base_vaddr, depth, disasm, is_valid_gadget,
             terminations=None, accept_candidate=None, accept_match=None,
             framed=True, ropblock=False, accept_decodes=None):
        # Fixed-width, naturally aligned ISA: the aligned linear sweep finds the
        # same gadgets as Galileo, faster, with no unintended gadgets. When
        # framed, keep only gadgets that restore the return address (lr/x30)
        # from the stack before returning. Byte `terminations`/`accept_match`
        # (Galileo-only) are unused here. Yields (vaddr, raw, decodes, frame).
        if ropblock:
            yield from self._ropblock_scan(opcodes, base_vaddr, depth, disasm,
                                           accept_candidate=accept_candidate,
                                           accept_decodes=accept_decodes)
            return
        yield from aligned_scan(
            opcodes, base_vaddr, depth, self.alignment, disasm, is_valid_gadget,
            restores_return_address=self.restores_return_address,
            is_return=self.is_return if framed else None,
            return_prologue=self.return_prologue_index,
            accept_candidate=accept_candidate)

    def _ropblock_scan(self, opcodes, base_vaddr, depth, disasm,
                       accept_candidate=None, accept_decodes=None):
        ''' Fixed-width, naturally-aligned ISA: run the abstract-gadget search
            as a single linear pass with a sliding window (framed_linear_search)
            rather than the per-offset/per-length backward walk. Every 4-byte
            aligned offset is a canonical instruction start, so this enumerates
            the same framed runs as backwards_framed_search while decoding the
            section only once (no unintended-instruction concern on AArch64). '''
        yield from framed_linear_search(
            opcodes, base_vaddr, depth, self.alignment, disasm,
            self.is_pc_reg_write, self.ropblock_branch_reg,
            self.is_stack_load, self.clobbers_reg, self.restores_return_address,
            splits=self.splits_gadget, accept_candidate=accept_candidate,
            accept_decodes=accept_decodes)

    @property
    def name(self) -> str:
        return 'AArch64 (ARM64)'

    # --- Byte-level gadget terminations -------------------------------------
    # Only consulted if this architecture is ever routed through Galileo; the
    # legal scan finds terminations by disassembly. Provided for completeness.

    def get_rop_terminations(self, **kwargs):
        # RET Rn = 0xD65F0000 | (Rn << 5); defaults to x30 (0xD65F03C0).
        return [{'bytes': _RN_LOW + b'[\x00-\x03]\x5f\xd6', 'size': 4}]

    def get_jop_terminations(self):
        # BR Rn = 0xD61F0000 | (Rn << 5); BLR Rn = 0xD63F0000 | (Rn << 5).
        return [{'bytes': _RN_LOW + b'[\x00-\x03][\x1f\x3f]\xd6', 'size': 4}]

    # --- Mnemonic classification --------------------------------------------

    @property
    def rop_termination_mnemonics(self) -> tuple[str, ...]:
        return ('ret',)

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
        return capstone.CS_ARCH_ARM64

    @property
    def mode(self):
        return capstone.CS_MODE_ARM

    @property
    def address_size(self) -> int:
        return 8

    @property
    def alignment(self) -> int:
        return 4

    @property
    def op_reg(self):
        return arm64_const.ARM64_OP_REG

    @property
    def op_mem(self):
        return arm64_const.ARM64_OP_MEM

    @property
    def op_imm(self):
        return arm64_const.ARM64_OP_IMM

    @property
    def sp(self) -> str:
        return 'sp'

    @property
    def bp(self) -> str:
        return 'x29'

    @property
    def flags(self) -> str:
        return 'nzcv'

    def is_valid_abstract_reg(self, name: str | int) -> bool:
        return str(name) in REGS and not self.is_stack_pointer(name)

    def is_return(self, insn) -> bool:
        ''' A `ret` (branches to lr/x30). Drives the framed scan's requirement
            that a ROP gadget restore lr from the stack. '''
        return self.base_mnemonic(insn.mnemonic) == 'ret'

    def restores_return_address(self, insn) -> bool:
        ''' Whether `insn` restores the return address (lr/x30) from the stack,
            e.g. `ldr x30, [sp, #off]` or `ldp x29, x30, [sp], #off`. Capstone
            exposes lr as a register operand and sp as the memory base. '''
        if self.base_mnemonic(insn.mnemonic) not in ('ldr', 'ldp'):
            return False
        ops = insn.operands
        loads_lr = any(op.type == self.op_reg and insn.reg_name(op.reg) in ('x30', 'lr')
                       for op in ops)
        from_stack = any(op.type == self.op_mem and insn.reg_name(op.mem.base) in ('sp', 'wsp')
                         for op in ops)
        return loads_lr and from_stack

    # --- ropblock (abstract-gadget) predicates ------------------------------

    _LOAD_MNEMONICS = ('ldr', 'ldp', 'ldur')

    # Full-width register aliases: alternative capstone spellings of the *same*
    # 64-bit register. capstone's `reg_name` renders x29/x30 as fp/lr (and the
    # zero/stack pointers as wzr/wsp in their 32-bit form), so a ROPLang operand
    # written `x29`/`x30`/`sp` would never match without folding these. The
    # 32-bit views (w0..w30) are deliberately absent: they are *narrower*
    # registers, governed by the sub-register (allow_reg_aliases) machinery, not
    # true aliases.
    _FULLWIDTH_ALIASES = {'fp': 'x29', 'lr': 'x30', 'wsp': 'sp', 'wzr': 'xzr'}

    def normalize_reg(self, name: str | int) -> str:
        ''' Fold a register name to its canonical 64-bit register, like x86's
            normalize_reg: the full-width aliases (fp->x29, lr->x30, wsp->sp,
            wzr->xzr) and the 32-bit views (w0..w30->x0..x30). This makes operand
            assignment and side-effect/clobber tracking spelling- and
            width-independent, so a `w9` write is seen to clobber `x9` (whose
            upper bits it zero-extends). Width is *not* collapsed for concrete
            operand equality -- see concrete_reg_equal. '''
        return self._norm(name)

    @classmethod
    def _norm(cls, name):
        ''' Fold AArch64 register aliases: the full-width aliases (fp->x29,
            lr->x30, wsp->sp, wzr->xzr) plus the 32-bit views w0..w30->x0..x30. '''
        n = str(name)
        if n in cls._FULLWIDTH_ALIASES:
            return cls._FULLWIDTH_ALIASES[n]
        if len(n) > 1 and n[0] == 'w' and n[1:].isdigit():
            return 'x' + n[1:]
        return n

    @staticmethod
    def _is_w_view(name) -> bool:
        ''' Whether `name` is a 32-bit view (w0..w30, wsp, wzr). '''
        n = str(name)
        return n in ('wsp', 'wzr') or (len(n) > 1 and n[0] == 'w' and n[1:].isdigit())

    def concrete_reg_equal(self, a: str | int, b: str | int) -> bool:
        ''' Equal iff both name the same canonical register at the same width.
            normalize_reg folds a 32-bit view up to its x-register for abstract
            assignment and side-effect tracking, but a concrete `w9` is not the
            full `x9` (mirroring x86's al/eax != rax), so matching stays
            width-aware. '''
        if self._is_w_view(a) != self._is_w_view(b):
            return False
        return self.normalize_reg(a) == self.normalize_reg(b)

    def operand_is_unmodified(self, operand) -> bool:
        # Memory addressing deliberately matches by base alone. Register and
        # immediate tokens, however, must denote their unshifted value. UXTX
        # and SXTX are identity extensions of a full 64-bit register.
        if operand.type == self.op_mem:
            return True
        return (operand.shift.value == 0 and operand.ext in (
            arm64_const.ARM64_EXT_INVALID,
            arm64_const.ARM64_EXT_UXTX, arm64_const.ARM64_EXT_SXTX))

    def is_pc_reg_write(self, insn) -> bool:
        # `ret` (branches through x30) and `br Xn`; `blr` is a call and excluded.
        return self.base_mnemonic(insn.mnemonic) in ('ret', 'br')

    def ropblock_branch_reg(self, insn):
        m = self.base_mnemonic(insn.mnemonic)
        if m in ('ret', 'br'):
            for op in insn.operands:
                if op.type == self.op_reg:
                    return self._norm(insn.reg_name(op.reg))
            if m == 'ret':
                return 'x30'                # bare `ret` branches through x30/lr
        return None

    def is_stack_load(self, insn, reg) -> bool:
        if self.base_mnemonic(insn.mnemonic) not in self._LOAD_MNEMONICS:
            return False
        ops = insn.operands
        from_stack = any(op.type == self.op_mem
                         and insn.reg_name(op.mem.base) in ('sp', 'wsp')
                         for op in ops)
        if not from_stack:
            return False
        return any(op.type == self.op_reg and self._norm(insn.reg_name(op.reg)) == reg
                   for op in ops)

    def clobbers_reg(self, insn, reg) -> bool:
        # A write that also reads `reg` is an in-place transform (e.g. PAC
        # `autiasp`, which authenticates the stacked x30, or `add x0, x0, #8`),
        # not a clobber. Exception: a value-destroying idiom
        # (`sub/eor/sbc xd, xd, xd`, `and xd, xd, xzr`) reads `reg` only
        # incidentally -- its result is independent of reg's prior value -- so it
        # IS a clobber.
        def touches(getter):
            return any(insn.reg_name(rid) and self._norm(insn.reg_name(rid)) == reg
                       for rid in getter(insn))
        if not touches(self.written_registers):
            return False
        if self._destroys_reg_value(insn, reg):
            return True
        return not touches(self.read_registers)

    def _destroys_reg_value(self, insn, reg) -> bool:
        ''' Whether `insn` writes `reg` with a value independent of its prior
            contents although it nominally reads it: `sub/eor/sbc xd, xn, xm`
            with every register operand == reg (-> 0 / carry-only), or
            `and xd, xn, xzr` (masks to zero). '''
        m = self.base_mnemonic(insn.mnemonic)
        regs = [o for o in insn.operands if o.type == self.op_reg]
        names = [self._norm(insn.reg_name(o.reg)) for o in regs]
        if m in ('sub', 'eor', 'sbc') and len(names) == 3 and all(n == reg for n in names):
            return True
        if m == 'and' and len(names) >= 2 and names[0] == reg \
                and any(n in ('xzr', 'wzr') for n in names[1:]):
            return True
        return False

