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

import pytest

from rop3.symbolic import (
    SymbolicAnalyzer, SymbolicResult, SymbolicMemoryAccess, TRITON_AVAILABLE)

from conftest import make_gadget, make_operation

needs_triton = pytest.mark.skipif(
    not TRITON_AVAILABLE, reason='the Triton library is not installed')


# --- graceful behaviour without Triton / on an unsupported arch -----------

def test_empty_chain_is_unsupported():
    result = SymbolicAnalyzer().analyze_ropchain([])
    assert isinstance(result, SymbolicResult)
    assert result.supported is False
    assert result.reached is False


def test_missing_triton_is_reported_not_raised(x64):
    ''' Without Triton the analyzer must degrade gracefully (never raise), so
        ropchain search keeps working where the optional dep is absent. '''
    chain = [make_gadget(b'\xc3', 0x1000)]        # ret
    result = SymbolicAnalyzer().analyze_ropchain(chain)
    if not TRITON_AVAILABLE:
        assert result.supported is False
        assert 'Triton' in result.error
    else:
        assert result.supported is True


# --- real symbolic execution (only when Triton is installed) --------------

@needs_triton
def test_pop_rdi_ret_chain_reaches_final(x64):
    '''
    pop rdi ; ret  ->  ret (final)

    The first gadget consumes one stack slot (the popped value) and returns
    into the second. The analyzer must record two stack slots -- the popped
    value's and the return address of the first gadget -- and confirm the
    final gadget is reached once the return address is laid down.
    '''
    g1 = make_gadget(b'\x5f\xc3', 0x1000)         # pop rdi ; ret
    g2 = make_gadget(b'\xc3', 0x2000)             # ret  (final)

    result = SymbolicAnalyzer().analyze_ropchain([g1, g2])

    assert result.supported is True
    assert result.reached is True
    # Exactly one return-address slot chains g1 -> g2.
    assert len(result.stack_layout) == 1
    slot = result.stack_layout[0]
    assert slot['target'] == 0x2000
    # pop rdi consumes [sp+0], so the return address sits at [sp+8].
    assert slot['offset'] == 8


@needs_triton
def test_return_addresses_are_relative_to_base(x64):
    ''' Two chained pops: the recorded offsets must reflect the running stack
        pointer, independent of the concrete base address. '''
    g1 = make_gadget(b'\x5f\xc3', 0x1000)         # pop rdi ; ret
    g2 = make_gadget(b'\x5e\xc3', 0x2000)         # pop rsi ; ret
    g3 = make_gadget(b'\xc3', 0x3000)             # ret (final)

    result = SymbolicAnalyzer().analyze_ropchain([g1, g2, g3])

    assert result.reached is True
    offsets = [s['offset'] for s in result.stack_layout]
    targets = [s['target'] for s in result.stack_layout]
    # g1's ret slot at +8 (after pop rdi), g2's ret slot at +24
    # (after pop rdi's slot, g1 ret slot, and pop rsi's slot).
    assert offsets == [8, 24]
    assert targets == [0x2000, 0x3000]


@needs_triton
def test_memory_write_is_annotated(x64):
    ''' A store gadget's memory write must be annotated. '''
    # mov [rax], rbx ; ret
    g1 = make_gadget(b'\x48\x89\x18\xc3', 0x1000)
    g2 = make_gadget(b'\xc3', 0x2000)

    result = SymbolicAnalyzer().analyze_ropchain([g1, g2])

    writes = [m for m in result.memory_accesses if m.kind == 'write']
    assert writes, 'expected the store to be annotated'


# --- symbolic (indeterminate) initial state -------------------------------

@needs_triton
def test_data_slot_reads_are_concrete_zero_return_slots_carry_targets(x64):
    '''
    Two-pass emulation lays the chain out and re-executes. A stack slot the chain
    only pops as *data* (pop rdi's value) is unpopulated, so it reads back as a
    concrete 0; a slot that holds a *return address* reads back as the next
    gadget's address the layout pass filled in.
    '''
    g1 = make_gadget(b'\x5f\xc3', 0x1000)         # pop rdi ; ret
    g2 = make_gadget(b'\xc3', 0x2000)             # ret (final)

    result = SymbolicAnalyzer().analyze_ropchain([g1, g2])
    base = result.base

    reads = {m.address: m.value for m in result.memory_accesses
             if m.kind == 'read'}
    assert reads[base] == 0            # pop rdi's data slot: never filled
    assert reads[base + 8] == 0x2000   # g1's return slot: filled with g2


@needs_triton
def test_return_into_constant_is_unreachable(x64):
    '''
    A gadget that pushes a constant and returns transfers control to that fixed
    address: even after the layout pass fills the slot, the `push` overwrites it,
    so control never reaches the next gadget. It does not redirect the stack
    pointer, so it is unreached but not a pivot; the pushed slot reads back as
    the constant.
    '''
    g1 = make_gadget(b'\x68\x41\x41\x41\x41\xc3', 0x1000)   # push 0x41414141 ; ret
    g2 = make_gadget(b'\xc3', 0x2000)

    result = SymbolicAnalyzer().analyze_ropchain([g1, g2])

    assert result.supported is True
    assert result.reached is False
    assert result.pivots == []
    writes = [m for m in result.memory_accesses if m.kind == 'write']
    assert writes and writes[0].value == 0x41414141   # chain-defined -> concrete


@needs_triton
def test_store_of_undefined_register_is_concrete_zero(x64):
    '''
    A store of a register the chain never defined writes its concrete initial
    value, which is zero -- the annotation reports a concrete 0.
    '''
    g1 = make_gadget(b'\x48\x89\x18\xc3', 0x1000)   # mov [rax], rbx ; ret
    g2 = make_gadget(b'\xc3', 0x2000)

    result = SymbolicAnalyzer().analyze_ropchain([g1, g2])

    writes = [m for m in result.memory_accesses if m.kind == 'write']
    assert writes
    assert writes[0].value == 0


@needs_triton
def test_chain_pinned_pointer_keeps_concrete_address(x64):
    ''' When the chain fixes a pointer to a concrete value, the dereference is a
        real, concrete address (all emulated state is concrete). '''
    # mov ecx, 0x404000 ; mov [rcx], rax ; ret
    g = make_gadget(b'\xb9\x00\x40\x40\x00\x48\x89\x01\xc3', 0x1000)
    gf = make_gadget(b'\xc3', 0x2000)

    result = SymbolicAnalyzer().analyze_ropchain([g, gf])

    writes = [m for m in result.memory_accesses if m.kind == 'write']
    assert writes
    assert writes[0].address == 0x404000
    assert writes[0].on_stack is False


# --- stack pivots (jmp-like transfers off the payload) --------------------

@needs_triton
def test_leave_ret_is_flagged_as_a_pivot(x64):
    '''
    A `jmp(reg)` realized as a stack pivot (`push rax ; pop rbp ; leave ; ret`).
    `leave` (mov rsp, rbp ; pop rbp) redirects the stack pointer, so gadget #3 is
    flagged as a pivot -- a structural property, independent of the fact that,
    once the layout pass fills the slot it pops from, control still reaches the
    last gadget.
    '''
    g1 = make_gadget(b'\x58\xc3', 0x1000)             # pop rax ; ret
    g2 = make_gadget(b'\x48\x8b\x40\x10\xc3', 0x2000)  # mov rax,[rax+0x10] ; ret
    g3 = make_gadget(b'\x50\x5d\xc3', 0x3000)         # push rax ; pop rbp ; ret
    g4 = make_gadget(b'\xc9\xc3', 0x4000)             # leave ; ret   (pivot)
    g5 = make_gadget(b'\xc3', 0x5000)                 # ret (final "nop")

    result = SymbolicAnalyzer().analyze_ropchain([g1, g2, g3, g4, g5])

    assert result.supported is True
    assert [p['gadget_index'] for p in result.pivots] == [3]


@needs_triton
def test_explicit_sp_writes_are_pivots(x64):
    ''' Any gadget that writes the stack pointer other than by push/pop/ret is a
        pivot: `add rsp, imm`, `mov rsp, reg`, `pop rsp`. '''
    final = make_gadget(b'\xc3', 0x9000)              # ret
    for code, addr in [(b'\x48\x83\xc4\x08\xc3', 0x1000),   # add rsp, 8 ; ret
                       (b'\x48\x89\xc4\xc3', 0x2000),       # mov rsp, rax ; ret
                       (b'\x5c\xc3', 0x3000)]:              # pop rsp ; ret
        g = make_gadget(code, addr)
        result = SymbolicAnalyzer().analyze_ropchain([g, final])
        assert [p['gadget_index'] for p in result.pivots] == [0], code.hex()


@needs_triton
def test_jmp_reg_is_unreached_but_not_a_pivot(x64):
    '''
    A `jmp reg` tail transfers control through a register, not the stack, and
    does not write the stack pointer. With the register left at zero, control
    does not reach the next gadget, but the transition is unreached rather than a
    pivot.
    '''
    g1 = make_gadget(b'\xff\xe0', 0x1000)         # jmp rax
    g2 = make_gadget(b'\xc3', 0x2000)             # ret

    result = SymbolicAnalyzer().analyze_ropchain([g1, g2])

    assert result.reached is False
    assert result.pivots == []


@needs_triton
def test_deterministic_chain_has_no_pivots(x64):
    ''' A plain pop/ret chain is fully stack-driven, so no pivots are flagged. '''
    g1 = make_gadget(b'\x5f\xc3', 0x1000)         # pop rdi ; ret
    g2 = make_gadget(b'\x5e\xc3', 0x2000)         # pop rsi ; ret
    g3 = make_gadget(b'\xc3', 0x3000)             # ret (final)

    result = SymbolicAnalyzer().analyze_ropchain([g1, g2, g3])

    assert result.reached is True
    assert result.pivots == []



@needs_triton
def test_internal_taken_branch_is_not_reached(x64):
    '''
    Emulation must follow the concrete control flow. A gadget with an
    internal conditional branch that is taken does not execute its trailing
    `ret`, so it must not be credited with reaching the next gadget.
    `jne 0x100c ; ret` with the initial ZF=0 takes the branch to 0x100c, leaving
    the `ret` unreachable -- before the fix the analyzer blindly ran the `ret` and
    reported reached=True.
    '''
    g1 = make_gadget(b'\x75\x0a\xc3', 0x1000)     # jne 0x100c ; ret
    g2 = make_gadget(b'\xc3', 0x2000)             # ret (would-be next)
    result = SymbolicAnalyzer().analyze_ropchain([g1, g2])
    assert result.supported is True
    assert result.reached is False


@needs_triton
def test_rep_string_op_still_reaches(x64):
    '''
    A `rep` string op is the exception to the internal-branch rule. Triton
    re-runs it at the same address once per iteration, so the PC stays put
    between iterations -- that is not an internal branch, and the trailing `ret`
    must still be followed. `mov ecx, 3 ; rep stosb ; ret` leaves the loop with a
    non-zero count at the rep, yet control still reaches the next gadget.
    '''
    g1 = make_gadget(b'\xb9\x03\x00\x00\x00\xf3\xaa\xc3', 0x1000)  # mov ecx,3 ; rep stosb ; ret
    g2 = make_gadget(b'\xc3', 0x2000)             # ret (final)
    result = SymbolicAnalyzer().analyze_ropchain([g1, g2])
    assert result.supported is True
    assert result.reached is True


# --- dereference classification ------------------------------------------

# mov ecx, 0x404000 ; mov [rcx], rax ; ret -- store to a pinned off-stack ptr
_PINNED_STORE = b'\xb9\x00\x40\x40\x00\x48\x89\x01\xc3'


@needs_triton
def test_off_stack_access_is_a_dereference(x64):
    ''' A store through a pinned pointer that is not on the emulated stack is a
        dereference and shows up in result.dereferences. '''
    g1 = make_gadget(_PINNED_STORE, 0x1000)
    g2 = make_gadget(b'\xc3', 0x2000)

    result = SymbolicAnalyzer().analyze_ropchain([g1, g2])

    derefs = result.dereferences
    assert len(derefs) == 1
    d = derefs[0]
    assert d.is_dereference is True
    assert d.on_stack is False
    assert d.kind == 'write'
    assert d.address == 0x404000


@needs_triton
def test_stack_pop_is_not_a_dereference(x64):
    ''' pop rdi reads from the stack -- legitimate chain traffic, not a pointer
        dereference -- so it must not be classified as one. '''
    g1 = make_gadget(b'\x5f\xc3', 0x1000)         # pop rdi ; ret
    g2 = make_gadget(b'\xc3', 0x2000)

    result = SymbolicAnalyzer().analyze_ropchain([g1, g2])

    assert result.dereferences == []
    # the pop's read is still recorded, just as on-stack
    assert any(m.kind == 'read' and m.on_stack for m in result.memory_accesses)


# --- frame-mask-driven side-effect / dereference classification -----------
#
# A memory access is classified from the Gadget's frame mask (whether the
# instruction that performed it is framing machinery -- terminator or stacked
# return-address restore) rather than from its address alone:
#   * is_side_effect  = write by a body (non-framing) instruction
#   * is_dereference  = off-stack access by a body (non-framing) instruction
# The matrix below pins every (kind, from_frame, on_stack) combination, then
# integration tests confirm the real emulator produces each one.

_BASE = 0x7ffffff00000          # matches SymbolicAnalyzer's 64-bit stack base
_ON = _BASE + 0x40              # an on-stack address (>= base)
_OFF = 0x404000                 # an off-stack address


@pytest.mark.parametrize('kind,from_frame,address,is_se,is_deref', [
    # body writes: always a side effect; a dereference only when off-stack
    ('write', False, _ON,  True,  False),
    ('write', False, _OFF, True,  True),
    # framing writes: the gadget's own stack machinery -- never either
    ('write', True,  _ON,  False, False),
    ('write', True,  _OFF, False, False),
    # body reads: never a side effect; a dereference only when off-stack
    ('read',  False, _ON,  False, False),
    ('read',  False, _OFF, False, True),
    # framing reads (pop/ret/frame-restore): never either, on- or off-stack
    ('read',  True,  _ON,  False, False),
    ('read',  True,  _OFF, False, False),
])
def test_access_classification_matrix(kind, from_frame, address, is_se, is_deref):
    ''' Every (kind x from_frame x on_stack) combination of the frame-mask-driven
        classification, independent of Triton. '''
    acc = SymbolicMemoryAccess(0x1000, 0x1005, kind, address, 8, 0xab, _BASE,
                               from_frame=from_frame)
    assert acc.on_stack is (address >= _BASE)
    assert acc.is_side_effect is is_se
    assert acc.is_dereference is is_deref


# --- intended (store-op) writes vs. unintended side effects ---------------
#
# A body store by a gadget that realizes a store op (`st`) is the chain's
# *intended* memory write, carried on the access's `intended` bit (from
# Gadget.intends_memory_write). It is reported apart from unexpected side
# effects: an intended write is neither a side effect nor a dereference.


def test_intended_body_write_is_not_a_side_effect_or_dereference():
    ''' With `intended` set, an off-stack body store is the chain's intended
        memory write -- is_intended_write, and excluded from both the side
        effect and the dereference lists it would otherwise populate. '''
    acc = SymbolicMemoryAccess(0x1000, 0x1005, 'write', _OFF, 8, 0xab, _BASE,
                               from_frame=False, intended=True)
    assert acc.is_intended_write is True
    assert acc.is_side_effect is False
    assert acc.is_dereference is False
    # Compare the same write without the store-op provenance: a plain side
    # effect and dereference, as before.
    plain = SymbolicMemoryAccess(0x1000, 0x1005, 'write', _OFF, 8, 0xab, _BASE,
                                 from_frame=False, intended=False)
    assert plain.is_intended_write is False
    assert plain.is_side_effect is True
    assert plain.is_dereference is True


def test_intended_flag_only_affects_writes():
    ''' `intended` rides on every access of a store-op gadget, but only a write
        is an intended write; a read of such a gadget is still a dereference. '''
    read = SymbolicMemoryAccess(0x1000, 0x1005, 'read', _OFF, 8, 0, _BASE,
                                from_frame=False, intended=True)
    assert read.is_intended_write is False
    assert read.is_dereference is True


def test_intended_write_to_dict_exposes_flags():
    ''' The serialized form carries both the raw `intended` provenance and the
        derived `intended_write` classification. '''
    d = SymbolicMemoryAccess(0x1000, 0x1005, 'write', _OFF, 8, 0xaa, _BASE,
                             from_frame=False, intended=True).to_dict()
    assert d['intended'] is True
    assert d['intended_write'] is True
    assert d['side_effect'] is False
    assert d['dereference'] is False


def test_intended_writes_reported_apart_from_side_effects():
    ''' memory_side_effects drops intended writes; intended_writes collects
        them; the report gives them their own section. '''
    intended = SymbolicMemoryAccess(0x1000, 0x1000, 'write', _OFF, 8, 0xaa,
                                    _BASE, from_frame=False, intended=True)
    side = SymbolicMemoryAccess(0x1000, 0x1004, 'write', _OFF + 0x100, 8, 0xbb,
                                _BASE, from_frame=False, intended=False)
    res = SymbolicResult(base=_BASE, memory_accesses=[intended, side],
                         reached=True)
    assert res.intended_writes == [intended]
    assert res.memory_side_effects == [side]
    report = '\n'.join(res.report_lines())
    assert 'intended memory writes (requested by store ops)' in report
    assert 'memory writes (side effects)' in report


def test_detect_aliasing_still_tracks_intended_write_as_producer():
    ''' An intended `st` write is reported apart from the dereferences, but it
        is a real store: a second write to the region before a read is still a
        clobber (the read's intended value was overwritten). '''
    detect = SymbolicAnalyzer._detect_aliasing
    intended_w = SymbolicMemoryAccess(0x1000, 0x1000, 'write', _OFF, 8, 1, _BASE,
                                      from_frame=False, intended=True)
    body_w = SymbolicMemoryAccess(0x1000, 0x1004, 'write', _OFF, 8, 2, _BASE,
                                  from_frame=False)
    body_r = SymbolicMemoryAccess(0x1000, 0x1008, 'read', _OFF, 8, 0, _BASE,
                                  from_frame=False)
    warnings = detect([intended_w, body_w, body_r], 8)
    assert len(warnings) == 1 and warnings[0].relation == 'overlap'


# -- provenance: OperationDef.writes_memory derives the intended-write bit --

def test_store_op_writes_memory_but_load_and_move_do_not(x64):
    ''' The intended-write provenance comes from OperationDef.writes_memory: a
        store op (`st`, `mov [op1], op2`) writes memory by design; a load
        (`ld`), a constant-load (`lc`) and a register move (`mov`) do not. '''
    import rop3.parser as parser
    get = parser.Parser().get_op
    assert get('st').writes_memory is True
    assert get('ld').writes_memory is False
    assert get('lc').writes_memory is False
    assert get('mov').writes_memory is False


@needs_triton
def test_matched_store_gadget_write_is_intended(x64):
    ''' End to end: matching `st` against a store gadget stamps the gadget with
        intends_memory_write, so the emulator classifies its write as an
        intended memory write rather than an unexpected side effect. '''
    # mov [rax], rbx ; ret -- realizes st([rax], rbx)
    store = make_gadget(b'\x48\x89\x18\xc3', 0x1000)
    matched = make_operation('st', ['rax', 'rbx']).filter_gadgets([store])
    assert matched and matched[0].intends_memory_write is True
    final = make_gadget(b'\xc3', 0x2000)

    result = SymbolicAnalyzer().analyze_ropchain([matched[0], final])

    assert len(result.intended_writes) == 1
    assert result.memory_side_effects == []
    assert result.dereferences == []


@needs_triton
def test_unmatched_store_gadget_write_stays_a_side_effect(x64):
    ''' The same store gadget without store-op provenance (never matched) keeps
        its write classified as an ordinary side effect -- the behaviour the
        intended-write path refines, confirmed unchanged for raw gadgets. '''
    store = make_gadget(b'\x48\x89\x18\xc3', 0x1000)   # mov [rax], rbx ; ret
    assert store.intends_memory_write is False
    final = make_gadget(b'\xc3', 0x2000)

    result = SymbolicAnalyzer().analyze_ropchain([store, final])

    assert result.intended_writes == []
    assert len(result.memory_side_effects) == 1


def test_from_frame_defaults_to_body():
    ''' Built without the flag (as the output tests and any external caller do),
        an access is treated as a body access -- the pre-frame-mask behaviour. '''
    acc = SymbolicMemoryAccess(0x1000, 0x1005, 'write', _OFF, 8, 1, _BASE)
    assert acc.from_frame is False
    assert acc.is_side_effect is True
    assert acc.is_dereference is True


def test_memory_access_to_dict_includes_frame_and_side_effect():
    ''' The serialized form exposes the frame bit and both derived flags. '''
    body = SymbolicMemoryAccess(0x1000, 0x1005, 'write', _OFF, 8, 0xaa, _BASE,
                                from_frame=False).to_dict()
    assert body['from_frame'] is False
    assert body['side_effect'] is True
    assert body['dereference'] is True

    framing = SymbolicMemoryAccess(0x1000, 0x1005, 'write', _OFF, 8, 0xaa, _BASE,
                                   from_frame=True).to_dict()
    assert framing['from_frame'] is True
    assert framing['side_effect'] is False
    assert framing['dereference'] is False


def test_framing_write_excluded_from_side_effects():
    ''' memory_writes keeps every store, but memory_side_effects drops framing
        stores (the gadget's own stack machinery). x86 has no framing store, so
        this path is pinned with a hand-built result. '''
    body = SymbolicMemoryAccess(0x1000, 0x1000, 'write', _OFF, 8, 0xaa, _BASE,
                                from_frame=False)
    framing = SymbolicMemoryAccess(0x1000, 0x1004, 'write', _BASE, 8, 0xbb, _BASE,
                                   from_frame=True)
    res = SymbolicResult(base=_BASE, memory_accesses=[body, framing], reached=True)
    assert res.memory_writes == [body, framing]
    assert res.memory_side_effects == [body]
    report = '\n'.join(res.report_lines())
    assert 'memory writes (side effects)' in report


# -- the emulator produces each matrix row for real ------------------------

@needs_triton
def test_onstack_body_write_is_side_effect_not_dereference(x64):
    ''' A body store landing inside the emulated stack window (here [rsp] after
        no pop) is a genuine memory side effect even though it is on-stack -- the
        address-only heuristic would have dismissed it as stack traffic. '''
    g1 = make_gadget(b'\x48\x89\x04\x24\xc3', 0x1000)   # mov [rsp], rax ; ret
    g2 = make_gadget(b'\xc3', 0x2000)

    result = SymbolicAnalyzer().analyze_ropchain([g1, g2])

    se = result.memory_side_effects
    assert len(se) == 1
    assert se[0].on_stack is True and se[0].from_frame is False
    assert result.dereferences == []


@needs_triton
def test_offstack_body_read_is_dereference_not_side_effect(x64):
    ''' A load through a pinned off-stack pointer is a dereference to mine, but a
        read is never a side effect. '''
    # mov ecx, 0x404000 ; mov rax, [rcx] ; ret
    g1 = make_gadget(b'\xb9\x00\x40\x40\x00\x48\x8b\x01\xc3', 0x1000)
    g2 = make_gadget(b'\xc3', 0x2000)

    result = SymbolicAnalyzer().analyze_ropchain([g1, g2])

    assert len(result.dereferences) == 1
    d = result.dereferences[0]
    assert d.kind == 'read' and d.address == 0x404000 and d.from_frame is False
    assert result.memory_side_effects == []


@needs_triton
def test_offstack_body_write_is_both_side_effect_and_dereference(x64):
    ''' `push` stores below the stack pointer (off-stack): a body write, so both
        a side effect and a dereference; the `ret` that then reads the pushed
        slot is framing and is neither. '''
    g1 = make_gadget(b'\x68\x41\x41\x41\x41\xc3', 0x1000)   # push 0x41414141 ; ret
    g2 = make_gadget(b'\xc3', 0x2000)

    result = SymbolicAnalyzer().analyze_ropchain([g1, g2])

    se = result.memory_side_effects
    assert len(se) == 1 and se[0].kind == 'write' and se[0].value == 0x41414141
    assert result.dereferences == [se[0]]
    # the ret's read of the pushed slot is framing machinery, not a dereference
    assert any(m.kind == 'read' and m.from_frame and not m.is_dereference
               for m in result.memory_accesses)


@needs_triton
def test_frame_restore_offstack_read_is_not_a_dereference(x64):
    '''
    `pop rsp` pivots the stack pointer to a popped value; the trailing `ret`
    then reads its return address from that off-stack location. That read is the
    gadget's own return machinery -- a framing instruction in the frame mask --
    not a wild pointer dereference, so it must not be reported as one even though
    its address lands off the emulated stack window. The address-only heuristic
    used to flag it; the frame mask does not.
    '''
    g1 = make_gadget(b'\x5c\xc3', 0x1000)         # pop rsp ; ret
    g2 = make_gadget(b'\xc3', 0x2000)             # ret (final)

    result = SymbolicAnalyzer().analyze_ropchain([g1, g2])

    # the ret's off-stack read is still recorded ...
    offstack = [m for m in result.memory_accesses
                if m.kind == 'read' and not m.on_stack]
    assert offstack, 'expected the ret to read its target off-stack'
    assert all(m.from_frame for m in offstack)
    # ... but as framing machinery, not a pointer dereference or side effect.
    assert result.dereferences == []
    assert result.memory_side_effects == []


@needs_triton
def test_body_store_is_a_memory_side_effect(x64):
    ''' A store by a body instruction is a memory side effect (`from_frame`
        False); the gadget's framing pop/ret reads never are. '''
    g1 = make_gadget(_PINNED_STORE, 0x1000)       # mov ecx,0x404000 ; mov [rcx],rax ; ret
    g2 = make_gadget(b'\x5f\xc3', 0x2000)         # pop rdi ; ret
    g3 = make_gadget(b'\xc3', 0x3000)             # ret (final)

    result = SymbolicAnalyzer().analyze_ropchain([g1, g2, g3])

    se = result.memory_side_effects
    assert len(se) == 1
    assert se[0].address == 0x404000
    assert all(m.kind == 'write' and not m.from_frame for m in se)


# --- aliasing / clobber detection ----------------------------------------

@needs_triton
def test_clean_store_then_load_is_not_flagged(x64):
    ''' A store to [rcx] immediately followed by a load of the same [rcx] is the
        intended data flow and must raise no aliasing warning. '''
    # mov ecx,0x404000 ; mov [rcx],rax ; mov rdx,[rcx] ; ret
    code = b'\xb9\x00\x40\x40\x00\x48\x89\x01\x48\x8b\x11\xc3'
    g1 = make_gadget(code, 0x1000)
    g2 = make_gadget(b'\xc3', 0x2000)

    result = SymbolicAnalyzer().analyze_ropchain([g1, g2])

    assert result.aliasing_warnings == []


@needs_triton
def test_overwritten_region_before_load_is_flagged(x64):
    ''' A side-effect write to [rcx] between the store and the load clobbers the
        value, so the load is flagged with an `overlap` warning. '''
    # mov ecx,0x404000 ; mov [rcx],rax ; mov [rcx],rbx ; mov rdx,[rcx] ; ret
    code = b'\xb9\x00\x40\x40\x00\x48\x89\x01\x48\x89\x19\x48\x8b\x11\xc3'
    g1 = make_gadget(code, 0x1000)
    g2 = make_gadget(b'\xc3', 0x2000)

    result = SymbolicAnalyzer().analyze_ropchain([g1, g2])

    assert len(result.aliasing_warnings) == 1
    w = result.aliasing_warnings[0]
    assert w.relation == 'overlap'
    assert w.read.address == 0x404000


@needs_triton
def test_nearby_write_is_flagged_within_window(x64):
    ''' A write to an adjacent address (rcx+8) is a potential clobber of a later
        read of [rcx] when it falls within the proximity window. '''
    # mov ecx,0x404000 ; mov [rcx],rax ; mov [rcx+8],rbx ; mov rdx,[rcx] ; ret
    code = b'\xb9\x00\x40\x40\x00\x48\x89\x01\x48\x89\x59\x08\x48\x8b\x11\xc3'
    g1 = make_gadget(code, 0x1000)
    g2 = make_gadget(b'\xc3', 0x2000)

    result = SymbolicAnalyzer().analyze_ropchain([g1, g2])

    near = [a for a in result.aliasing_warnings if a.relation == 'near']
    assert near, 'expected a nearby-write clobber warning'
    assert near[0].read.address == 0x404000


@needs_triton
def test_alias_window_controls_proximity(x64):
    ''' A write 16 bytes past the read's range is flagged only once the
        proximity window is widened to cover it. '''
    # mov ecx,0x404000 ; mov [rcx],rax ; mov [rcx+24],rbx ; mov rdx,[rcx] ; ret
    code = b'\xb9\x00\x40\x40\x00\x48\x89\x01\x48\x89\x59\x18\x48\x8b\x11\xc3'
    g1 = make_gadget(code, 0x1000)
    g2 = make_gadget(b'\xc3', 0x2000)

    tight = SymbolicAnalyzer().analyze_ropchain([g1, g2], alias_window=8)
    assert tight.aliasing_warnings == []

    wide = SymbolicAnalyzer().analyze_ropchain([g1, g2], alias_window=16)
    near = [a for a in wide.aliasing_warnings if a.relation == 'near']
    assert len(near) == 1
    assert near[0].distance == 16


def test_aliasing_ignores_framing_accesses():
    ''' Aliasing analysis considers dereferences only, so the frame mask keeps
        the chain's own stack machinery out of it. A framing write to a region
        is not a producer and cannot clobber a later read; a framing read is
        never itself flagged. Pinned with hand-built accesses (x86 produces no
        framing store). '''
    detect = SymbolicAnalyzer._detect_aliasing

    # A framing write then a body read of the same off-stack region: the framing
    # write is machinery, not a producer, so the read is not flagged.
    framing_w = SymbolicMemoryAccess(0x1000, 0x1000, 'write', _OFF, 8, 1, _BASE,
                                     from_frame=True)
    body_r = SymbolicMemoryAccess(0x1000, 0x1008, 'read', _OFF, 8, 0, _BASE,
                                  from_frame=False)
    assert detect([framing_w, body_r], 8) == []

    # Two *body* writes to the region before the read -> the earlier one is a
    # clobber: a real overlap warning (contrast case, proving detection works).
    body_w1 = SymbolicMemoryAccess(0x1000, 0x1000, 'write', _OFF, 8, 1, _BASE,
                                   from_frame=False)
    body_w2 = SymbolicMemoryAccess(0x1000, 0x1004, 'write', _OFF, 8, 2, _BASE,
                                   from_frame=False)
    warnings = detect([body_w1, body_w2, body_r], 8)
    assert len(warnings) == 1 and warnings[0].relation == 'overlap'

    # Swapping the first body write for a framing one removes the clobber: only
    # one body producer remains, so no warning.
    assert detect([framing_w, body_w2, body_r], 8) == []


# --- report content -------------------------------------------------------

@needs_triton
def test_report_lists_dereferences_and_warnings(x64):
    ''' The full report (printed always, not only under --verbose) carries the
        dereference list and any aliasing warning text. '''
    # store then overwrite then load -> one overlap warning + dereferences
    code = b'\xb9\x00\x40\x40\x00\x48\x89\x01\x48\x89\x19\x48\x8b\x11\xc3'
    g1 = make_gadget(code, 0x1000)
    g2 = make_gadget(b'\xc3', 0x2000)

    text = '\n'.join(SymbolicAnalyzer().analyze_ropchain([g1, g2]).report_lines())
    assert 'memory dereferences' in text
    assert 'aliasing/clobber warnings' in text
    assert '0x404000' in text
