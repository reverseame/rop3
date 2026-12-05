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

import rop3.utils as utils
from rop3.arch import arch_singleton, PayloadUnsupported
from rop3.archs.aarch64_arch import AArch64_Architecture
from rop3.gadfinder import GadFinder
from rop3.ropchain import RopChain

from conftest import make_gadget


def _op(op, dst=None, src=None, const=None):
    step = {'data': f'{op}({dst or ""},{src or ""})', 'op': op,
            'op1': dst, 'op2': src}
    if const is not None:
        step['payload_const'] = const
    return step


# --- Architecture.payload_frame (the exact per-gadget stack frame) ---------

def test_frame_pop_ret(x64):
    frame = x64.payload_frame(make_gadget(b'\x5f\xc3', 0x1000))   # pop rdi ; ret
    assert frame.slots == [('pop', 'rdi')]
    assert frame.trailing_pad == 0
    assert frame.consumes_return_address is True
    assert frame.exact is True


def test_frame_two_pops(x64):
    # pop rdi ; pop rbp ; ret
    frame = x64.payload_frame(make_gadget(b'\x5f\x5d\xc3', 0x1000))
    assert frame.slots == [('pop', 'rdi'), ('pop', 'rbp')]
    assert frame.exact is True
    assert frame.consumes_return_address is True


def test_frame_pop_extended_reg(x64):
    # pop rsi ; pop r15 ; ret  (REX-prefixed pop)
    frame = x64.payload_frame(make_gadget(b'\x5e\x41\x5f\xc3', 0x1000))
    assert frame.slots == [('pop', 'rsi'), ('pop', 'r15')]
    assert frame.exact is True


def test_frame_add_rsp_padding(x64):
    # add rsp, 0x18 ; ret  -> three don't-care words
    frame = x64.payload_frame(make_gadget(b'\x48\x83\xc4\x18\xc3', 0x1000))
    assert frame.slots == [('pad', None), ('pad', None), ('pad', None)]
    assert frame.exact is True
    assert frame.consumes_return_address is True


def test_frame_lea_rsp_padding(x64):
    # lea rsp, [rsp + 0x10] ; ret  -> two don't-care words
    frame = x64.payload_frame(make_gadget(b'\x48\x8d\x64\x24\x10\xc3', 0x1000))
    assert frame.slots == [('pad', None), ('pad', None)]
    assert frame.exact is True


def test_frame_ret_imm_trailing_pad(x64):
    # ret 0x10  -> pops the return address, then discards 2 words after it
    frame = x64.payload_frame(make_gadget(b'\xc2\x10\x00', 0x1000))
    assert frame.slots == []
    assert frame.trailing_pad == 2
    assert frame.consumes_return_address is True
    assert frame.exact is True


def test_frame_pop_then_ret_imm(x64):
    # pop rdi ; ret 8  -> one pop slot, then 1 trailing word after the next addr
    frame = x64.payload_frame(make_gadget(b'\x5f\xc2\x08\x00', 0x1000))
    assert frame.slots == [('pop', 'rdi')]
    assert frame.trailing_pad == 1


def test_frame_leave_is_inexact(x64):
    frame = x64.payload_frame(make_gadget(b'\xc9\xc3', 0x1000))   # leave ; ret
    assert frame.exact is False
    assert frame.consumes_return_address is True


def test_frame_pop_rsp_is_inexact(x64):
    frame = x64.payload_frame(make_gadget(b'\x5c\xc3', 0x1000))   # pop rsp ; ret
    assert frame.exact is False


def test_frame_sub_rsp_is_inexact(x64):
    # sub rsp, 8 ; ret  -> negative adjustment can't be modelled as padding
    frame = x64.payload_frame(make_gadget(b'\x48\x83\xec\x08\xc3', 0x1000))
    assert frame.exact is False


def test_frame_jmp_reg_tail(x64):
    frame = x64.payload_frame(make_gadget(b'\xff\xe0', 0x1000))   # jmp rax
    assert frame.consumes_return_address is False
    assert frame.exact is False


def test_frame_syscall_tail_consumes_no_return(x64):
    frame = x64.payload_frame(make_gadget(b'\x0f\x05', 0x1000))   # syscall
    assert frame.slots == []
    assert frame.consumes_return_address is False
    assert frame.exact is True


def test_frame_x86_32bit_word(x86):
    # pop edi ; ret  on 32-bit: same bytes, decoded as edi
    frame = x86.payload_frame(make_gadget(b'\x5f\xc3', 0x1000, mode=capstone.CS_MODE_32))
    assert frame.slots == [('pop', 'edi')]


def test_payload_frame_unsupported_arch():
    arch_singleton.reset()
    arch_singleton.initialize(AArch64_Architecture())
    g = make_gadget(b'\x5f\xc3', 0x1000)   # content irrelevant; arch gates it
    with pytest.raises(PayloadUnsupported):
        arch_singleton.arch.payload_frame(g)
    arch_singleton.reset()


# --- End-to-end payload layout through RopChain.search ---------------------

def _payload(gadgets, chain):
    rc = RopChain(GadFinder())
    solution = next(rc.search(gadgets, chain, output_payload=True))
    return solution, rc.last_payload


def test_payload_lc_constant(x64):
    gadgets = [make_gadget(b'\x5f\xc3', 0x1000)]            # pop rdi ; ret
    _, payload = _payload(gadgets, [_op('lc', dst='rdi', const=0x1234)])
    assert payload['supported'] is True
    assert payload['word'] == 8
    roles = [(w['role'], w['value']) for w in payload['words']]
    assert roles == [('gadget', 0x1000), ('value', 0x1234)]


def test_payload_side_effect_pop_is_padding(x64):
    # pop rdi ; pop rbp ; ret  -> rdi gets the constant, rbp is padding
    gadgets = [make_gadget(b'\x5f\x5d\xc3', 0x1000)]
    _, payload = _payload(gadgets, [_op('lc', dst='rdi', const=0x41)])
    roles = [w['role'] for w in payload['words']]
    assert roles == ['gadget', 'value', 'padding']
    assert payload['words'][1]['value'] == 0x41
    assert payload['words'][2]['value'] is None
    assert 'rbp' in payload['words'][2]['comment']


def test_payload_multi_gadget_interleaving(x64):
    gadgets = [
        make_gadget(b'\x5f\xc3', 0x1000),        # pop rdi ; ret
        make_gadget(b'\x5e\xc3', 0x2000),        # pop rsi ; ret
    ]
    chain = [_op('lc', dst='rdi', const=0xaa), _op('lc', dst='rsi', const=0xbb)]
    _, payload = _payload(gadgets, chain)
    layout = [(w['role'], w['value']) for w in payload['words']]
    assert layout == [
        ('gadget', 0x1000), ('value', 0xaa),
        ('gadget', 0x2000), ('value', 0xbb),
    ]


def test_payload_lc_without_constant_is_unset(x64):
    gadgets = [make_gadget(b'\x5f\xc3', 0x1000)]            # pop rdi ; ret
    _, payload = _payload(gadgets, [_op('lc', dst='rdi')])
    value_word = payload['words'][1]
    assert value_word['role'] == 'value'
    assert value_word['value'] is None
    assert '<SET VALUE>' in value_word['comment']


def test_payload_ret_imm_trailing_pad_after_next_addr(x64):
    gadgets = [
        make_gadget(b'\x5f\xc2\x08\x00', 0x1000),   # pop rdi ; ret 8
        make_gadget(b'\x5e\xc3', 0x2000),           # pop rsi ; ret
    ]
    chain = [_op('lc', dst='rdi', const=0xaa), _op('lc', dst='rsi', const=0xbb)]
    _, payload = _payload(gadgets, chain)
    layout = [(w['role'], w['value']) for w in payload['words']]
    # gadget0, its value, gadget1 addr (popped by ret 8), the ret-imm pad, then gadget1's value
    assert layout == [
        ('gadget', 0x1000), ('value', 0xaa),
        ('gadget', 0x2000), ('padding', None), ('value', 0xbb),
    ]


def test_payload_inexact_gadget_flagged(x64):
    # mov rdi, rax ; leave ; ret  realizes mov(rdi, rax) but is inexact (leave)
    gadgets = [make_gadget(b'\x48\x89\xc7\xc9\xc3', 0x1000)]
    rc = RopChain(GadFinder())
    solution = next(rc.search(gadgets, [_op('mov', dst='rdi', src='rax')],
                              output_payload=True))
    payload = rc.last_payload
    roles = [w['role'] for w in payload['words']]
    assert 'unknown' in roles


def test_payload_disabled_by_default(x64):
    gadgets = [make_gadget(b'\x5f\xc3', 0x1000)]
    rc = RopChain(GadFinder())
    next(rc.search(gadgets, [_op('lc', dst='rdi', const=0x1234)]))
    assert rc.last_payload is None


def test_lc_constant_does_not_change_matching(x64):
    ''' The optional lc constant is payload-only: assembly must be identical
        whether or not it (or --output-payload) is present. '''
    gadgets = [make_gadget(b'\x5f\xc3', 0x1000)]            # pop rdi ; ret
    plain = list(RopChain(GadFinder()).search(gadgets, [_op('lc', dst='rdi')]))
    withc = list(RopChain(GadFinder()).search(
        gadgets, [_op('lc', dst='rdi', const=0x1234)], output_payload=True))
    assert [g.text_repr for g in plain[0]] == [g.text_repr for g in withc[0]]


# --- Parsing the lc second operand -----------------------------------------

def test_parse_lc_constant(tmp_path, x64):
    f = tmp_path / 'chain.txt'
    f.write_text('lc(rdi, 0x1234)\nlc(rsi)\n')
    steps = RopChain(GadFinder())._parse_ropfile(str(f))
    assert steps[0]['payload_const'] == 0x1234
    assert 'payload_const' not in steps[1]


def test_parse_lc_constant_decimal_and_negative(tmp_path, x64):
    f = tmp_path / 'chain.txt'
    f.write_text('lc(rdi, 4919)\nlc(rsi, -1)\n')
    steps = RopChain(GadFinder())._parse_ropfile(str(f))
    assert steps[0]['payload_const'] == 4919
    assert steps[1]['payload_const'] == -1


def test_parse_lc_bad_constant_errors(tmp_path, x64):
    f = tmp_path / 'chain.txt'
    f.write_text('lc(rdi, notanumber)\n')
    with pytest.raises(SystemExit):
        RopChain(GadFinder())._parse_ropfile(str(f))


# --- Rendering (utils.output_payload) --------------------------------------

def test_render_output_payload(capsys):
    payload = {
        'supported': True, 'word': 8, 'endianness': 'little',
        'words': [
            {'value': 0x401234, 'role': 'gadget', 'comment': 'pop rdi ; ret'},
            {'value': 0x1234, 'role': 'value', 'comment': 'rdi = 0x1234'},
            {'value': None, 'role': 'padding', 'comment': 'padding (rbp)'},
            {'value': None, 'role': 'unknown', 'comment': 'unknown stack effect, verify manually'},
        ],
    }
    utils.output_payload(iter([object()]), lambda: payload)
    out = capsys.readouterr().out
    assert 'from struct import pack' in out
    assert "p = b''" in out
    assert "p += pack('<Q', 0x0000000000401234)  # pop rdi ; ret" in out
    assert "p += pack('<Q', 0x0000000000001234)  # rdi = 0x1234" in out
    assert "0x4141414141414141)  # padding (rbp)" in out
    assert '!! unknown stack effect' in out


def test_render_output_payload_32bit(capsys):
    payload = {
        'supported': True, 'word': 4, 'endianness': 'little',
        'words': [
            {'value': 0x8049000, 'role': 'gadget', 'comment': 'pop edi ; ret'},
            {'value': None, 'role': 'padding', 'comment': 'padding'},
        ],
    }
    utils.output_payload(iter([object()]), lambda: payload)
    out = capsys.readouterr().out
    assert "p += pack('<I', 0x08049000)  # pop edi ; ret" in out
    assert "0x41414141)  # padding" in out


def test_render_unsupported(capsys):
    payload = {'supported': False, 'reason': 'payload output is not supported for aarch64'}
    utils.output_payload(iter([object()]), lambda: payload)
    out = capsys.readouterr().out
    assert '# payload output is not supported for aarch64' in out


def test_render_negative_constant_masked(capsys):
    payload = {
        'supported': True, 'word': 8, 'endianness': 'little',
        'words': [{'value': -1, 'role': 'value', 'comment': 'rdi = -0x1'}],
    }
    utils.output_payload(iter([object()]), lambda: payload)
    out = capsys.readouterr().out
    assert "p += pack('<Q', 0xffffffffffffffff)" in out


class _FakeSymbolic:
    def report_lines(self):
        return ['concolic emulation (stack base 0x7fff0000):',
                '  final gadget reached: yes']


def test_render_payload_with_symbolic_report(capsys):
    payload = {
        'supported': True, 'word': 8, 'endianness': 'little',
        'words': [{'value': 0x401234, 'role': 'gadget', 'comment': 'pop rdi ; ret'},
                  {'value': 0x1234, 'role': 'value', 'comment': 'rdi = 0x1234'}],
    }
    utils.output_payload(iter([object()]), lambda: payload,
                         symbolic_report=lambda: _FakeSymbolic())
    out = capsys.readouterr().out
    assert '# --- symbolic validation (--symbolic) ---' in out
    assert '# concolic emulation (stack base 0x7fff0000):' in out
    assert 'final gadget reached: yes' in out
    # The symbolic report is commented, so the combined output stays valid Python.
    env = {}
    exec(out, env)
    assert len(env['p']) == 16


def test_render_payload_without_symbolic_report_has_no_marker(capsys):
    payload = {
        'supported': True, 'word': 8, 'endianness': 'little',
        'words': [{'value': 0x401234, 'role': 'gadget', 'comment': 'pop rdi ; ret'}],
    }
    utils.output_payload(iter([object()]), lambda: payload)
    out = capsys.readouterr().out
    assert 'symbolic validation' not in out


def test_pack_fmt():
    assert utils.pack_fmt(8, 'little') == '<Q'
    assert utils.pack_fmt(4, 'little') == '<I'
    assert utils.pack_fmt(8, 'big') == '>Q'
