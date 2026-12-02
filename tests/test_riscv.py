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
import pytest

import rop3.gadfinder as gadfinder
from rop3 import Rop3
from rop3.archs.riscv_arch import RISCV_Architecture
from rop3.binaries.elf import ELF

from conftest import (build_minimal_elf, EM_RISCV, EF_RISCV_RVC, ET_DYN,
                      make_operation, scan_frame)

# jalr x0, 0(ra)  == ret            (0x00008067, little-endian)
RET = b'\x67\x80\x00\x00'
# c.jr ra         == ret (compressed, 0x8082)
C_RET = b'\x82\x80'
# addi a0, a1, 0  == mv a0, a1      (0x00058513)
MV_A0_A1 = b'\x13\x85\x05\x00'
# ld ra, 8(sp)  -- restores the return address from the stack (0x00813083)
LD_RA_SP = b'\x83\x30\x81\x00'
# c.ldsp ra, 8(sp)  -- compressed ra restore (0x60a2)
C_LDSP_RA = b'\xa2\x60'
# ld a5, 8(sp)  -- stack-load of a5 (0x00813783)
LD_A5_SP = bytes.fromhex('83378100')
# jr a5    == jalr x0, 0(a5)  -- indirect jump through a5 (0x00078067)
JR_A5 = bytes.fromhex('67800700')
# c.jr a5  -- compressed indirect jump through a5 (0x8782)
C_JR_A5 = bytes.fromhex('8287')
# addi a0, a0, 8  -- in-place transform of a0 (reads AND writes a0) (0x00850513)
ADDI_A0_A0_8 = bytes.fromhex('13058500')
# addi a5, a5, 8  -- in-place transform of a5 (reads AND writes a5) (0x00878793)
ADDI_A5_A5_8 = bytes.fromhex('93878700')
# jalr a5  == jalr ra, 0(a5)  -- indirect CALL (links ra); not a return
JALR_A5 = bytes.fromhex('e7800700')
# c.jalr ra  -- compressed indirect CALL; not a return (0x9082)
C_JALR_RA = bytes.fromhex('8290')

pytestmark = pytest.mark.skipif(not hasattr(capstone, 'CS_ARCH_RISCV'),
                                reason='capstone build without RISC-V support')


# --- ELF detection & alignment -------------------------------------------

def test_elf_detects_riscv64():
    arch = ELF(build_minimal_elf(64, EM_RISCV, RET, 0x1000, ET_DYN), None).get_arch()
    assert isinstance(arch, RISCV_Architecture)
    assert arch.arch == capstone.CS_ARCH_RISCV
    assert arch.address_size == 8
    assert arch.alignment == 4                 # no C extension advertised


def test_elf_rvc_flag_enables_compressed_and_2byte_alignment():
    arch = ELF(build_minimal_elf(64, EM_RISCV, C_RET, 0x1000, ET_DYN,
                                 e_flags=EF_RISCV_RVC), None).get_arch()
    assert arch.alignment == 2
    assert arch.mode & capstone.CS_MODE_RISCVC


def test_elf_rvc_detected_within_rv64gc_flags():
    ''' rv64gc binaries report e_flags == 0x5 (RVC | float-abi-double); only
        the RVC bit (0x1) governs instruction alignment. '''
    arch = ELF(build_minimal_elf(64, EM_RISCV, C_RET, 0x1000, ET_DYN,
                                 e_flags=0x5), None).get_arch()
    assert arch.alignment == 2


def test_elf_riscv32_not_supported():
    with pytest.raises(NotImplementedError):
        ELF(build_minimal_elf(32, EM_RISCV, RET, 0x1000, ET_DYN), None)


# --- Architecture descriptors --------------------------------------------

def test_riscv_rop_terminations():
    assert [t['bytes'] for t in RISCV_Architecture(compressed=False).get_rop_terminations()] == [RET]
    compressed = RISCV_Architecture(compressed=True).get_rop_terminations()
    assert {t['size'] for t in compressed} == {4, 2}


def test_riscv_abstract_registers():
    arch = RISCV_Architecture()
    assert arch.is_valid_abstract_reg('a0')
    # The stack pointer drives the chain's control flow, so it must never fill
    # an abstract operand slot (the solver would otherwise clobber it).
    assert not arch.is_valid_abstract_reg('sp')
    assert not arch.is_valid_abstract_reg('zero')
    assert not arch.is_valid_abstract_reg('x0')


# --- Validity via real disassembly ---------------------------------------

def _disasm(code, compressed=False):
    mode = capstone.CS_MODE_RISCV64
    if compressed:
        mode |= capstone.CS_MODE_RISCVC
    md = capstone.Cs(capstone.CS_ARCH_RISCV, mode)
    md.detail = True
    return list(md.disasm(code, 0x1000))


def test_riscv_ret_is_valid_rop_gadget():
    decodes = _disasm(RET)
    assert decodes[-1].mnemonic == 'ret'
    assert RISCV_Architecture().is_valid_rop_gadget(decodes)


def test_riscv_compressed_ret_is_valid_rop_gadget():
    # Capstone renders the compressed return `c.jr ra` under its own mnemonic.
    decodes = _disasm(C_RET, compressed=True)
    assert (decodes[-1].mnemonic, decodes[-1].op_str) == ('c.jr', 'ra')
    assert RISCV_Architecture(compressed=True).is_valid_rop_gadget(decodes)


def test_riscv_compressed_indirect_jump_is_not_a_return():
    # `c.jr t0` is an indirect jump, not a stack-driven return.
    decodes = _disasm(b'\x82\x82', compressed=True)   # c.jr t0
    assert decodes[-1].mnemonic == 'c.jr'
    assert not RISCV_Architecture(compressed=True).is_valid_rop_gadget(decodes)


# --- End-to-end gadget search --------------------------------------------

def _elf_path(tmp_path, text, e_flags=0):
    data = build_minimal_elf(64, EM_RISCV, text, 0x1000, ET_DYN, e_flags=e_flags)
    path = tmp_path / 'sample.elf'
    path.write_bytes(data)
    return str(path)


def test_gadfinder_finds_ra_restoring_gadget(tmp_path):
    # ld ra, 8(sp) ; ret -- a real RISC-V ROP gadget (restores ra from stack).
    path = _elf_path(tmp_path, LD_RA_SP + RET)
    finder = gadfinder.GadFinder(depth=8, flags=gadfinder.ROP)
    reprs = {g.text_repr for g in finder.find([path])}
    assert 'ld ra, 8(sp) ; ret' in reprs
    assert 'ret' not in reprs                 # a bare ret does not restore ra


def test_gadfinder_drops_gadget_without_ra_restore(tmp_path):
    # mv a0, a1 ; ret does not reload ra, so it is not a usable ROP gadget.
    path = _elf_path(tmp_path, MV_A0_A1 + RET)
    finder = gadfinder.GadFinder(depth=8, flags=gadfinder.ROP)
    assert finder.find([path]) == []


def test_riscv_default_depth_fits_a_framed_gadget():
    # The x86 default (5 bytes) cannot fit `ld ra, off(sp) ; ret` (8 bytes), so
    # RISC-V must raise its default or the finder silently returns nothing.
    assert RISCV_Architecture().default_depth >= len(LD_RA_SP + RET)


def test_gadfinder_default_depth_finds_riscv_gadget(tmp_path):
    # Regression: with no explicit --depth, the finder must use the RISC-V
    # architecture default (not the 5-byte x86 default) and still find gadgets.
    path = _elf_path(tmp_path, LD_RA_SP + RET)
    finder = gadfinder.GadFinder(flags=gadfinder.ROP)   # depth defaults per-arch
    reprs = {g.text_repr for g in finder.find([path])}
    assert 'ld ra, 8(sp) ; ret' in reprs


def test_riscv_stack_cleanup_is_not_frame():
    ''' A constant stack-pointer cleanup (`c.addi16sp sp, imm`) is a stack pivot
        (is_stack_pivot) but not a framing instruction: control returns through
        `ra`, not the stack pointer, so the adjustment is a meaningful side
        effect, not plumbing. It is neither a frame prefix nor a return, so a
        scan leaves it undimmed and matchable. The ra restore (frame prefix) and
        terminator (return) are framed. Regression: c.addi16sp was wrongly
        dimmed / masked. '''
    arch = RISCV_Architecture(compressed=True)
    addi16sp = _disasm(b'\x25\x61', compressed=True)[0]        # c.addi16sp sp, 0x60
    assert arch.is_stack_pivot(addi16sp) is True
    assert arch.restores_return_address(addi16sp) is False             # real op, not framing
    assert arch.is_return(addi16sp) is False

    ld_ra = _disasm(b'\xf2\x60', compressed=True)[0]           # c.ldsp ra, ...
    ret = _disasm(b'\x82\x80', compressed=True)[0]             # c.jr ra
    assert arch.restores_return_address(ld_ra) is True                 # prologue: framed
    assert arch.is_return(ret) is True                         # terminator: framed


def test_riscv_written_registers_from_encoding():
    # capstone raises on regs_access() for RISC-V, so writes come from the
    # encoding: rd is operand 0, absent for stores/branches/register-jumps.
    arch = RISCV_Architecture(compressed=True)

    def writes(code):
        insn = _disasm(code, compressed=True)[0]
        return {insn.reg_name(r) for r in arch.written_registers(insn)}

    assert writes(b'\x33\x85\xc5\x00') == {'a0'}      # add a0, a1, a2
    assert writes(b'\x03\xb5\x05\x00') == {'a0'}      # ld  a0, 0(a1)
    assert writes(b'\x2e\x95') == {'a0'}              # c.add a0, a1
    assert writes(b'\x23\xb0\xb5\x00') == set()       # sd (store) -> no reg write
    assert writes(b'\x82\x80') == set()               # c.jr ra
    assert writes(b'\x67\x80\x00\x00') == set()       # ret

    # The encoding-derived writes drive operand semantics through
    # Operation.filter_gadgets. Two consequences worth pinning here:
    import rop3.operation as operation
    from rop3.arch import arch_singleton
    from rop3.gadget import Gadget
    arch_singleton.reset()
    arch_singleton.initialize(RISCV_Architecture(compressed=True))
    mode = capstone.CS_MODE_RISCV64 | capstone.CS_MODE_RISCVC
    md = capstone.Cs(capstone.CS_ARCH_RISCV, mode)
    md.detail = True

    def gadget(code):
        decodes = list(md.disasm(code, 0x1000))
        return Gadget(filename='t', arch=capstone.CS_ARCH_RISCV, mode=mode,
                      vaddr=0x1000, decodes=decodes, bytes=code,
                      frame=scan_frame(decodes))

    # (1) An immediate operand (addi a0, a0, 8) must not leak into the src
    # register set or slot_op2, and an immediate query must not match a register
    # add gadget (mirrors the x86 immediate handling).
    imm = gadget(LD_RA_SP + _i(0x13, 0, 10, 10, 8) + RET)       # ld ra ; addi a0,a0,8 ; ret
    matched = make_operation('add', ['a0', '8']).filter_gadgets([imm])
    assert matched and matched[0].src == {'a0'} and matched[0].slot_op2 is None
    reg = gadget(LD_RA_SP + _r(0x33, 0, 0x00, 10, 10, 11) + RET)  # ld ra ; add a0,a0,a1 ; ret
    assert make_operation('add', ['a0', '8']).filter_gadgets([reg]) == []

    # (2) A store writes no register (its result is in memory), so reusing its
    # address register afterwards does not make the gadget contradictory.
    sd = _s(0x23, 3, 11, 10, 0)                                 # sd a0, 0(a1)
    mv = _i(0x13, 0, 11, 12, 0)                                 # mv a1, a2 (reuses a1)
    reuse = gadget(LD_RA_SP + sd + mv + RET)
    assert make_operation('st', ['a1', 'a0']).filter_gadgets([reuse])


def test_riscv_calculate_side_effects_without_regs_access():
    # Regression: gadget annotation crashed with CS_ERR_ARCH because side-effect
    # computation called capstone's regs_access(), unimplemented for RISC-V; it
    # now derives writes from the encoding instead.
    from rop3.arch import arch_singleton
    from rop3.gadget import Gadget
    arch_singleton.reset()
    arch_singleton.initialize(RISCV_Architecture())
    code = b'\x33\x85\xc5\x00' + RET          # add a0, a1, a2 ; ret
    decodes = _disasm(code)
    gadget = Gadget(filename='t', arch=capstone.CS_ARCH_RISCV,
                    mode=RISCV_Architecture().mode, vaddr=0x1000,
                    decodes=decodes, bytes=code)
    gadget.calculate_side_effects()           # must not raise
    assert 'a0' in gadget.side_regs


def _riscv_op_matches(op, operands, body):
    ''' Build a framed gadget `ld ra, 8(sp) ; <body> ; ret` and return whether
        the given operation matches it via the RISC-V ROPLang patterns. '''
    import rop3.operation as operation
    from rop3.arch import arch_singleton
    from rop3.gadget import Gadget
    arch_singleton.reset()
    arch_singleton.initialize(RISCV_Architecture(compressed=True))
    mode = capstone.CS_MODE_RISCV64 | capstone.CS_MODE_RISCVC
    md = capstone.Cs(capstone.CS_ARCH_RISCV, mode)
    md.detail = True
    code = LD_RA_SP + body + RET
    decodes = list(md.disasm(code, 0x1000))
    gadget = Gadget(filename='t', arch=capstone.CS_ARCH_RISCV, mode=mode,
                    vaddr=0x1000, decodes=decodes, bytes=code,
                    frame=scan_frame(decodes))
    return bool(make_operation(op, operands).filter_gadgets([gadget]))


def _r(op, f3, f7, rd, rs1, rs2):
    import struct
    return struct.pack('<I', (f7 << 25) | (rs2 << 20) | (rs1 << 15) | (f3 << 12) | (rd << 7) | op)


def _i(op, f3, rd, rs1, imm):
    import struct
    return struct.pack('<I', ((imm & 0xfff) << 20) | (rs1 << 15) | (f3 << 12) | (rd << 7) | op)


def _s(op, f3, rs1, rs2, imm):
    import struct
    return struct.pack('<I', (((imm >> 5) & 0x7f) << 25) | (rs2 << 20) | (rs1 << 15)
                       | (f3 << 12) | ((imm & 0x1f) << 7) | op)


# rd=a0(10), rs1/rs2 = a0(10)/a1(11), sp=2, zero=0
@pytest.mark.parametrize('op,operands,body', [
    ('add', ['a0', 'a1'], _r(0x33, 0, 0x00, 10, 10, 11)),   # add a0,a0,a1
    ('add', ['a0', 'a1'], b'\x2e\x95'),                     # c.add a0,a1
    ('sub', ['a0', 'a1'], _r(0x33, 0, 0x20, 10, 10, 11)),   # sub a0,a0,a1
    ('and', ['a0', 'a1'], _r(0x33, 7, 0x00, 10, 10, 11)),   # and a0,a0,a1
    ('or',  ['a0', 'a1'], _r(0x33, 6, 0x00, 10, 10, 11)),   # or  a0,a0,a1
    ('xor', ['a0', 'a1'], _r(0x33, 4, 0x00, 10, 10, 11)),   # xor a0,a0,a1
    ('inc', ['a0'],       _i(0x13, 0, 10, 10, 1)),          # addi a0,a0,1
    ('neg', ['a0'],       _r(0x33, 0, 0x20, 10, 0, 10)),    # neg a0,a0
    ('not', ['a0'],       _i(0x13, 4, 10, 10, -1)),         # not a0,a0
    ('mov', ['a0', 'a1'], _i(0x13, 0, 10, 11, 0)),          # mv a0,a1
    ('mov', ['a0', 'a1'], b'\x2e\x85'),                     # c.mv a0,a1
    ('mov', ['a0', 'a1'], _r(0x33, 0, 0x00, 10, 0, 11)),    # add a0,zero,a1
    ('lc',  ['a0'],       _i(0x03, 3, 10, 2, 16)),          # ld a0,16(sp)
    ('lc',  ['a0'],       b'\x02\x65'),                     # c.ldsp a0,0(sp)
    ('lc',  ['a0'],       b'\x02\x45'),                     # c.lwsp a0,0(sp)
    ('ld',  ['s0', 's0'], b'\x00\x60'),                     # c.ld  s0,0(s0)
    ('ld',  ['s0', 's0'], b'\x00\x40'),                     # c.lw  s0,0(s0)
    ('st',  ['s0', 's0'], b'\x00\xe0'),                     # c.sd  s0,0(s0) -> [s0]<-s0
    ('st',  ['s0', 's0'], b'\x00\xc0'),                     # c.sw  s0,0(s0)
    ('and', ['s0', '0'],  b'\x01\x88'),                     # c.andi s0,0
    ('add', ['sp', '32'], b'\x05\x61'),                     # c.addi16sp sp,0x20
    ('ld',  ['a0', 'a1'], _i(0x03, 3, 10, 11, 0)),          # ld a0,0(a1)
    ('st',  ['a1', 'a0'], _s(0x23, 3, 11, 10, 0)),          # sd a0,0(a1) -> [a1]<-a0
    # immediate forms: addi/andi/ori/xori reg, reg, #imm  ==  op(reg, #imm)
    ('add', ['a0', '8'],  _i(0x13, 0, 10, 10, 8)),          # addi a0,a0,8
    ('add', ['a0', '8'],  b'\x21\x05'),                     # c.addi a0,8
    ('and', ['a0', '12'], _i(0x13, 7, 10, 10, 12)),         # andi a0,a0,12
    ('or',  ['a0', '5'],  _i(0x13, 6, 10, 10, 5)),          # ori a0,a0,5
    ('xor', ['a0', '5'],  _i(0x13, 4, 10, 10, 5)),          # xori a0,a0,5
    # inside the restore frame (the helper prepends `ld ra`): any body
    # instruction matches, in any order -- a load deep in the frame and a
    # non-pop `mv` do not block a later `ld` (s0=x8, s1=x9, s7=x23).
    ('lc',  ['s7'], MV_A0_A1 + _i(0x03, 3, 23, 2, 24)),     # ...mv a0,a1 ; ld s7
    ('mov', ['a0', 'a1'], MV_A0_A1 + _i(0x03, 3, 23, 2, 24)),
    ('lc',  ['s0'], _i(0x03, 3, 8, 2, 8) + _i(0x03, 3, 9, 2, 16) + _i(0x03, 3, 23, 2, 24)),
    ('lc',  ['s1'], _i(0x03, 3, 8, 2, 8) + _i(0x03, 3, 9, 2, 16) + _i(0x03, 3, 23, 2, 24)),
    ('lc',  ['s7'], _i(0x03, 3, 8, 2, 8) + _i(0x03, 3, 9, 2, 16) + _i(0x03, 3, 23, 2, 24)),
])
def test_riscv_roplang_patterns_match(op, operands, body):
    assert _riscv_op_matches(op, operands, body)


def test_riscv_junk_before_prologue_suppresses_in_frame_match():
    ''' Junk ahead of the prologue is never allowed. An operation that sits
        inside the restore frame (here `c.addi16sp sp, 0x20` -> add(sp, 32))
        matches when the gadget opens with the `ld ra` prologue, but NOT when a
        non-framing instruction precedes it -- that leading instruction would
        execute unaccounted-for. The junk-free window (opening at the prologue)
        is emitted separately by the scan, so coverage is not lost. '''
    import capstone
    from rop3.arch import arch_singleton
    from rop3.gadget import Gadget
    arch_singleton.reset()
    arch_singleton.initialize(RISCV_Architecture(compressed=True))
    mode = capstone.CS_MODE_RISCV64 | capstone.CS_MODE_RISCVC
    md = capstone.Cs(capstone.CS_ARCH_RISCV, mode)
    md.detail = True

    def gadget(code):
        decodes = list(md.disasm(code, 0x1000))
        return Gadget(filename='t', arch=capstone.CS_ARCH_RISCV, mode=mode,
                      vaddr=0x1000, decodes=decodes, bytes=code,
                      frame=scan_frame(decodes))

    addi16sp = b'\x05\x61'                              # c.addi16sp sp, 0x20
    clean = gadget(LD_RA_SP + addi16sp + RET)          # ld ra ; c.addi16sp ; ret
    junked = gadget(MV_A0_A1 + LD_RA_SP + addi16sp + RET)  # mv a0,a1 ; ld ra ; c.addi16sp ; ret
    add_sp = make_operation('add', ['sp', '32'])
    assert add_sp.filter_gadgets([clean])              # prologue-first: matches
    assert add_sp.filter_gadgets([junked]) == []       # pre-prologue junk: rejected


def test_riscv_lc_realization_set():
    ''' Complete set of RISC-V `lc` single-gadget realizations: the plain
        `ld`/`lw` (rd, [sp]) loads and the compressed `c.ldsp`/`c.lwsp` stack
        loads. Pins the yaml so any change to lc.yaml surfaces here. '''
    import rop3.parser as parser
    from rop3.arch import arch_singleton
    arch_singleton.reset()
    arch_singleton.initialize(RISCV_Architecture(compressed=True))
    defn = parser.Parser().get_op('lc')
    mnems = [r.links[0].items[0].mnemonic
             for r in defn.realizations if r.is_single_gadget]
    assert mnems == ['ld', 'lw', 'c.ldsp', 'c.lwsp']


def test_riscv_lc_enumerates_every_pop_in_frame():
    ''' Unbound `lc` reports every pop in a restore frame as its own match, one
        gadget copy per restored register (`ld ra ; ld s0 ; ld s1 ; ld s7 ; ret`
        -> lc(s0), lc(s1), lc(s7)); the ra restore stays framing and is not
        enumerated. '''
    import capstone
    from rop3.arch import arch_singleton
    from rop3.gadget import Gadget
    arch_singleton.reset()
    arch_singleton.initialize(RISCV_Architecture(compressed=True))
    mode = capstone.CS_MODE_RISCV64 | capstone.CS_MODE_RISCVC
    md = capstone.Cs(capstone.CS_ARCH_RISCV, mode)
    md.detail = True
    # ld ra ; ld s0 ; c.ldsp a0 ; ld s7 ; ret  -- mixes a compressed pop
    code = (LD_RA_SP + _i(0x03, 3, 8, 2, 8) + b'\x02\x65'
            + _i(0x03, 3, 23, 2, 24) + RET)
    decodes = list(md.disasm(code, 0x1000))
    gadget = Gadget(filename='t', arch=capstone.CS_ARCH_RISCV, mode=mode,
                    vaddr=0x1000, decodes=decodes, bytes=code,
                    frame=scan_frame(decodes))

    matched = make_operation('lc').filter_gadgets([gadget])
    dsts = sorted(next(iter(g.dst)) for g in matched)
    assert dsts == ['a0', 's0', 's7']              # one lc per pop (incl. c.ldsp), ra excluded


def test_riscv_jmp_is_a_stack_pivot(tmp_path):
    ''' jmp is a stack pivot (SP <- op1) with two realizations: the clean move
        (mv sp, reg) and the frame-pointer `addi sp, s0, off` epilogue pivot.
        A zero-offset addi renders as `mv`, so the addi realization exists to
        catch the common non-zero framesize form the plain move cannot. '''
    import struct
    import rop3.parser as parser
    from rop3 import Rop3
    from rop3.arch import arch_singleton
    arch_singleton.reset()
    arch_singleton.initialize(RISCV_Architecture(compressed=False))

    # Realization 0: a compound reusing mov(REG_SP -> sp, op1).
    jmp = parser.Parser().get_op('jmp')
    assert not jmp.realizations[0].is_single_gadget
    ref = jmp.realizations[0].links[0]
    assert ref.name == 'mov' and ref.bindings == {'op1': 'sp', 'op2': 'op1'}
    # Realization 1: a raw single-gadget `addi sp, op1, <any imm>`.
    assert jmp.realizations[1].is_single_gadget
    addi = jmp.realizations[1].links[0].items[0]
    assert addi.mnemonic == 'addi'

    # end-to-end: ld ra, 8(sp) ; mv sp, a0 ; ret  realizes jmp(a0) (clean move)
    mv_sp_a0 = struct.pack('<I', (0 << 20) | (10 << 15) | (2 << 7) | 0x13)  # mv sp, a0
    path = _elf_path(tmp_path, LD_RA_SP + mv_sp_a0 + RET)
    chains = Rop3(path, depth=40).find_op('jmp', operands=['a0'])
    texts = [g.text_repr for chain in chains for g in chain]
    assert any('mv sp, a0' in t for t in texts)

    # end-to-end: addi sp, s0, -0x90 ; ld ra, 8(sp) ; ret  realizes jmp(s0) --
    # the frame-pointer pivot a plain move can't match (non-zero offset). The
    # sp destination survives despite being re-derived (never a guarded clobber).
    addi_sp_s0 = _i(0x13, 0, 2, 8, -0x90)                    # addi sp, s0, -0x90
    path = _elf_path(tmp_path, addi_sp_s0 + LD_RA_SP + RET)
    chains = Rop3(path, depth=40).find_op('jmp', operands=['s0'])
    texts = [g.text_repr for chain in chains for g in chain]
    assert any('addi sp, s0, -0x90' in t for t in texts)


def test_riscv_roplang_skips_flag_ops():
    ''' The carry/flag operations do not translate to RISC-V (no condition or
        carry flags) and expose no realizations. jmp-rel is *not* in this set:
        it reuses lc + spa, both of which RISC-V supports, so it stays a
        realizable compound (see the cross-arch matrix). '''
    import rop3.parser as parser
    from rop3.arch import arch_singleton
    arch_singleton.reset()
    arch_singleton.initialize(RISCV_Architecture())
    for name in ('gcf-eqc', 'gcf-ltc'):
        assert parser.Parser().get_op(name).realizations == []


def test_riscv_gcf_ops_marked_not_available():
    ''' The gcf-* operations carry an explicit `available: false` marker on
        RISC-V and raise OperationNotAvailable when used. '''
    import rop3.operation as operation
    import rop3.parser as parser
    from rop3.arch import arch_singleton
    arch_singleton.reset()
    arch_singleton.initialize(RISCV_Architecture())

    assert issubclass(parser.OperationNotAvailable, parser.ParserException)
    for name in ('gcf-eqc', 'gcf-ltc'):
        defn = parser.Parser().get_op(name)
        assert defn.available is False
        assert defn.unavailable_reason            # a human-readable reason
        with pytest.raises(parser.OperationNotAvailable):
            make_operation(name)


def test_gcf_ops_still_available_on_x86(x86):
    ''' The availability marker is per-architecture: gcf-* remain realizable on
        x86 and must not raise. '''
    import rop3.operation as operation
    import rop3.parser as parser
    defn = parser.Parser().get_op('gcf-eqc')
    assert defn.available is True and defn.realizations
    make_operation('gcf-eqc')                # must not raise


def test_gadfinder_compressed_2byte_ra_restore(tmp_path):
    # With RVC, alignment relaxes to 2 bytes: a compressed ra restore + return.
    path = _elf_path(tmp_path, C_LDSP_RA + C_RET, e_flags=EF_RISCV_RVC)
    finder = gadfinder.GadFinder(depth=4, flags=gadfinder.ROP)
    gadgets = finder.find([path])
    assert {g.text_repr for g in gadgets} == {'c.ldsp ra, 8(sp) ; c.jr ra'}
    assert all(g.vaddr % 2 == 0 for g in gadgets)


# --- ropblock (abstract-gadget) return strategies -------------------------
# The abstract-gadget search frames a gadget by its *return strategy*: the tail
# writes PC from a register the gadget first loads off the stack. On RISC-V the
# non-trivial terminators are `ret` (jalr x0, 0(ra)), the pure indirect jumps
# `jr`/`c.jr`, and the compressed return `c.jr ra`; the linking `jalr`/`c.jalr`
# are calls and are not return strategies.

def test_riscv_intermediate_ret_splits_jop_gadget():
    '''
    Regression: `ret` (jalr x0, 0(ra)) must be treated as an unconditional
    transfer so an *intermediate* one splits a JOP/ropblock gadget -- `ret ;
    jr a5` stops executing at the internal `ret`, so it is not a valid `jr a5`
    gadget. x86 and AArch64 already list their return among the unconditional
    branches; RISC-V omitted it.
    '''
    arch = RISCV_Architecture()
    assert 'ret' in arch.unconditional_branch_mnemonics
    decodes = _disasm(RET + JR_A5)                      # ret ; jr a5
    assert [d.mnemonic for d in decodes] == ['ret', 'jr']
    assert not arch.is_valid_jop_gadget(decodes)        # internal ret ends it early
    # a plain `jr a5` on its own is still a valid JOP terminator
    assert arch.is_valid_jop_gadget(_disasm(JR_A5))


def test_riscv_clobbers_reg_read_guard():
    '''
    Regression: an in-place transform that also *reads* the register (e.g.
    `addi a0, a0, 8`) is not a clobber -- the stack-derived value is preserved,
    exactly as x86 (`add rax, 8`) and AArch64 handle it. A write that does not
    read the register (`mv a0, a1`) still clobbers it. Without the read-guard a
    ropblock gadget that transforms its stack-loaded branch target was wrongly
    dropped on RISC-V only.
    '''
    arch = RISCV_Architecture()
    addi = _disasm(ADDI_A0_A0_8)[0]                     # addi a0, a0, 8
    mv = _disasm(MV_A0_A1)[0]                           # mv a0, a1 (addi a0, a1, 0)
    assert not arch.clobbers_reg(addi, 'a0')            # reads+writes a0: preserved
    assert arch.clobbers_reg(mv, 'a0')                  # writes a0 from a1: clobber
    assert not arch.clobbers_reg(mv, 'a1')              # a1 only read


def test_riscv_ropblock_transformed_branch_target_is_kept(tmp_path):
    ''' End-to-end: `ld a5, 8(sp) ; addi a5, a5, 8 ; jr a5` frames a ropblock
        gadget -- the addi transforms the stack-loaded target in place (not a
        clobber), so the data flow prologue -> terminator survives. '''
    path = _elf_path(tmp_path, LD_A5_SP + ADDI_A5_A5_8 + JR_A5)
    reprs = {g.text_repr for g in Rop3(path, depth=16, ropblock=True).gadgets()}
    assert 'ld a5, 8(sp) ; addi a5, a5, 8 ; jr a5' in reprs


def test_riscv_ropblock_terminators_and_branch_regs():
    arch = RISCV_Architecture(compressed=True)
    one = lambda code: _disasm(code, compressed=True)[0]

    ret, c_ret = one(RET), one(C_RET)          # ret / c.jr ra
    jr_a5, c_jr_a5 = one(JR_A5), one(C_JR_A5)  # jr a5 / c.jr a5
    jalr, c_jalr = one(JALR_A5), one(C_JALR_RA)

    # `ret`/`c.jr ra` return through ra; `jr`/`c.jr` through the named register.
    assert arch.is_pc_reg_write(ret) and arch.ropblock_branch_reg(ret) == 'ra'
    assert arch.is_pc_reg_write(c_ret) and arch.ropblock_branch_reg(c_ret) == 'ra'
    assert arch.is_pc_reg_write(jr_a5) and arch.ropblock_branch_reg(jr_a5) == 'a5'
    assert arch.is_pc_reg_write(c_jr_a5) and arch.ropblock_branch_reg(c_jr_a5) == 'a5'
    # `jalr`/`c.jalr` link ra (they are calls): excluded from ropblock terminators.
    assert not arch.is_pc_reg_write(jalr)
    assert not arch.is_pc_reg_write(c_jalr)


def test_riscv_ropblock_ret_reloads_ra(tmp_path):
    # `ret` returns through ra, so a ropblock `ret` gadget must reload ra from the
    # stack: ld ra, 8(sp) ; ... ; ret.
    path = _elf_path(tmp_path, LD_RA_SP + MV_A0_A1 + RET)
    reprs = {g.text_repr for g in Rop3(path, depth=16, ropblock=True).gadgets()}
    assert 'ld ra, 8(sp) ; mv a0, a1 ; ret' in reprs


def test_riscv_ropblock_compressed_cjr_ra(tmp_path):
    # The compressed return c.jr ra, framed by a compressed ra restore.
    path = _elf_path(tmp_path, C_LDSP_RA + MV_A0_A1 + C_RET, e_flags=EF_RISCV_RVC)
    reprs = {g.text_repr for g in Rop3(path, depth=16, ropblock=True).gadgets()}
    assert 'c.ldsp ra, 8(sp) ; mv a0, a1 ; c.jr ra' in reprs


def test_riscv_ropblock_indirect_jump_through_stack_loaded_reg(tmp_path):
    # ld a5, 8(sp) ; ... ; jr a5 -- the tail jumps through a5, loaded from the
    # stack and never clobbered: a register-return ropblock gadget.
    path = _elf_path(tmp_path, LD_A5_SP + MV_A0_A1 + JR_A5)
    reprs = {g.text_repr for g in Rop3(path, depth=16, ropblock=True).gadgets()}
    assert 'ld a5, 8(sp) ; mv a0, a1 ; jr a5' in reprs


def test_riscv_ropblock_needs_a_stack_prologue_for_the_branch_reg(tmp_path):
    # `jr a5` with no prior stack load of a5 has an attacker-uncontrolled target:
    # not a ropblock gadget.
    path = _elf_path(tmp_path, MV_A0_A1 + JR_A5)
    assert Rop3(path, depth=16, ropblock=True).gadgets() == []


def test_riscv_ropblock_excludes_call(tmp_path):
    # Even with ra stack-loaded, `c.jalr ra` is a call (it links ra), not a return
    # strategy, so it frames nothing.
    path = _elf_path(tmp_path, C_LDSP_RA + C_JALR_RA, e_flags=EF_RISCV_RVC)
    assert Rop3(path, depth=16, ropblock=True).gadgets() == []


def test_riscv_clobbers_reg_value_destroying():
    ''' A value-destroying idiom that only incidentally reads the register
        (`sub a0,a0,a0`, `xor a0,a0,a0`, `and a0,a0,zero`, all producing a
        constant) IS a clobber, unlike the genuine in-place `addi a0,a0,8`. The
        compressed forms fuse rd with rs1 (`c.sub a0,a0`, `c.xor a0,a0`,
        `c.andi a0,0`) and must be recognized just the same. '''
    arch = RISCV_Architecture()
    sub = _disasm(bytes.fromhex('3305a540'))[0]    # sub a0, a0, a0
    xor = _disasm(bytes.fromhex('3345a500'))[0]    # xor a0, a0, a0
    andz = _disasm(bytes.fromhex('33750500'))[0]   # and a0, a0, zero
    addi = _disasm(bytes.fromhex('13058500'))[0]   # addi a0, a0, 8
    csub = _disasm(bytes.fromhex('098d'), compressed=True)[0]   # c.sub a0, a0
    cxor = _disasm(bytes.fromhex('298d'), compressed=True)[0]   # c.xor a0, a0
    candi = _disasm(bytes.fromhex('0189'), compressed=True)[0]  # c.andi a0, 0
    cxor_src = _disasm(bytes.fromhex('298e'), compressed=True)[0]  # c.xor a2, a0
    assert arch.clobbers_reg(sub, 'a0')
    assert arch.clobbers_reg(xor, 'a0')
    assert arch.clobbers_reg(andz, 'a0')
    assert arch.clobbers_reg(csub, 'a0')
    assert arch.clobbers_reg(cxor, 'a0')
    assert arch.clobbers_reg(candi, 'a0')
    assert not arch.clobbers_reg(addi, 'a0')       # in-place, still controllable
    assert not arch.clobbers_reg(cxor_src, 'a0')   # a0 only read, not destroyed
