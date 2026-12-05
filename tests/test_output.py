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

import csv
import io
import json

import pytest

import rop3.utils as utils

from conftest import make_gadget, make_operation


def test_output_gadgets_json(x64, capsys):
    gadgets = [make_gadget(b'\x58\xc3', 0x1000), make_gadget(b'\x5b\xc3', 0x1010)]
    utils.output_gadgets(gadgets, 'json')
    data = json.loads(capsys.readouterr().out)
    assert [g['vaddr'] for g in data] == ['0x1000', '0x1010']
    assert data[0]['gadget'] == 'pop rax ; ret'


def test_output_gadgets_csv(x64, capsys):
    gadgets = [make_gadget(b'\x58\xc3', 0x1000)]
    utils.output_gadgets(gadgets, 'csv')
    rows = list(csv.DictReader(io.StringIO(capsys.readouterr().out)))
    assert rows[0]['vaddr'] == '0x1000'
    assert rows[0]['gadget'] == 'pop rax ; ret'
    assert rows[0]['bytes'] == '58c3'


def test_output_gadgets_text(x64, capsys, monkeypatch):
    monkeypatch.setattr('sys.stdout.isatty', lambda: False, raising=False)
    utils.output_gadgets([make_gadget(b'\x58\xc3', 0x1000)], 'text')
    out = capsys.readouterr().out
    assert 'pop rax ; ret' in out
    assert '\033' not in out


def test_output_ropchains_json(x64, capsys):
    chain = [make_gadget(b'\x58\xc3', 0x1000), make_gadget(b'\x5b\xc3', 0x1010)]
    utils.output_ropchains([chain], 'json', exhaustive=True)
    data = json.loads(capsys.readouterr().out)
    assert len(data) == 1 and len(data[0]) == 2


def test_output_ropchains_csv_has_chain_index(x64, capsys):
    chain = [make_gadget(b'\x58\xc3', 0x1000)]
    utils.output_ropchains([chain], 'csv', exhaustive=True)
    rows = list(csv.DictReader(io.StringIO(capsys.readouterr().out)))
    assert rows[0]['chain'] == '1'


def test_output_ropchains_text_non_exhaustive_takes_first(x64, capsys):
    ''' Non-exhaustive text output consumes only the first chain (lazy). '''
    def gen():
        yield [make_gadget(b'\x58\xc3', 0x1000)]
        raise AssertionError('second chain should not be consumed')
    utils.output_ropchains(gen(), 'text', exhaustive=False)
    assert 'pop rax ; ret' in capsys.readouterr().out


@pytest.mark.parametrize('fmt', ['json', 'csv', 'text', 'tuple'])
def test_output_ropchains_non_exhaustive_is_lazy_for_every_format(x64, capsys, fmt):
    ''' Without --exhaustive, every format (not just text/tuple) consumes
        only the first chain; changing the output format must not turn a
        first-solution query into a full exhaustive search. '''
    def gen():
        yield [make_gadget(b'\x58\xc3', 0x1000)]
        raise AssertionError('second chain should not be consumed')
    utils.output_ropchains(gen(), fmt, exhaustive=False)   # must not raise
    out = capsys.readouterr().out
    if fmt == 'json':
        assert len(json.loads(out)) == 1                   # exactly the first chain


def test_output_ropchains_json_non_exhaustive_single(x64, capsys):
    ''' JSON non-exhaustive emits a one-element list (the first chain). '''
    chains = [[make_gadget(b'\x58\xc3', 0x1000)], [make_gadget(b'\x5b\xc3', 0x1010)]]
    utils.output_ropchains(iter(chains), 'json', exhaustive=False)
    data = json.loads(capsys.readouterr().out)
    assert len(data) == 1


# --- Tuple format ---------------------------------------------------------

def test_gadget_tuple_repr_two_operand(x64):
    import rop3.operation as operation
    g = make_gadget(b'\x48\x89\xc7\xc3', 0x1000)          # mov rdi, rax ; ret
    matched = make_operation('mov', ['rdi', 'rax']).filter_gadgets([g])
    assert matched[0].tuple_repr() == '⟨mov, rdi, rax, {rdi}, {rax}⟩'


def test_gadget_tuple_repr_one_operand_omits_op2(x64):
    import rop3.operation as operation
    g = make_gadget(b'\x48\xf7\xd8\xc3', 0x1000)          # neg rax ; ret
    matched = make_operation('neg', ['rax']).filter_gadgets([g])
    # <neg, rax, {written}, {read}> -- exactly one operand before the sets.
    t = matched[0].tuple_repr()
    assert t.startswith('⟨neg, rax, {') and t.endswith('⟩')
    assert t.count('{') == 2                               # only the two reg sets


def test_gadget_tuple_repr_excludes_stack_pointer(x64):
    # pop rax ; ret writes rax (and rsp, which is excluded); reads nothing but rsp.
    t = make_gadget(b'\x58\xc3', 0x1000).tuple_repr()
    assert t == '⟨, {rax}, {}⟩'                  # unmatched: empty op/operands
    assert 'rsp' not in t


def test_gadget_tuple_repr_immediate_operand(x64):
    import rop3.operation as operation
    g = make_gadget(b'\x48\xc7\xc0\xff\xff\xff\xff\xc3', 0x1000)   # mov rax, -1 ; ret
    matched = make_operation('mov', ['rax']).filter_gadgets([g])
    # The immediate source shows as a literal, not a dropped/None operand.
    assert matched[0].tuple_repr() == '⟨mov, rax, -1, {rax}, {}⟩'


def test_output_gadgets_tuple(x64, capsys):
    import rop3.operation as operation
    g = make_gadget(b'\x48\x89\xc7\xc3', 0x1000)          # mov rdi, rax ; ret
    matched = make_operation('mov', ['rdi', 'rax']).filter_gadgets([g])
    utils.output_gadgets(matched, 'tuple')
    out = capsys.readouterr().out
    assert '@ 0x1000]: ⟨mov, rdi, rax, {rdi}, {rax}⟩' in out


# --- symbolic memory report is printed after each chain (always) ----------

from rop3.symbolic import SymbolicMemoryAccess, AliasingWarning, SymbolicResult


def _symbolic_result_with_deref_and_warning():
    ''' A hand-built SymbolicResult (no Triton needed): one off-stack write and
        read of 0x404000, with an overlap aliasing warning between them. '''
    base = 0x7ffffff00000
    w = SymbolicMemoryAccess(0x1000, 0x1005, 'write', 0x404000, 8, 0xaa, base)
    r = SymbolicMemoryAccess(0x1000, 0x100b, 'read', 0x404000, 8, 0xbb, base)
    warning = AliasingWarning(r, [w], 'overlap', 0)
    return SymbolicResult(base=base, memory_accesses=[w, r],
                          aliasing_warnings=[warning], reached=True)


def test_output_ropchains_prints_memory_report_after_chain(x64, capsys):
    ''' With a symbolic_report getter, the full memory report is printed to
        stdout after the chain -- always, independent of verbosity. '''
    chain = [make_gadget(b'\x58\xc3', 0x1000)]
    result = _symbolic_result_with_deref_and_warning()
    utils.output_ropchains([chain], 'text',
                           symbolic_report=lambda: result)
    out = capsys.readouterr().out
    assert 'pop rax ; ret' in out
    assert out.index('pop rax ; ret') < out.index('memory dereferences')
    assert 'memory dereferences' in out
    assert 'aliasing/clobber warnings' in out
    assert '0x404000' in out


def test_output_ropchains_json_embeds_symbolic(x64, capsys):
    ''' JSON output with a symbolic getter wraps each chain with its report. '''
    chain = [make_gadget(b'\x58\xc3', 0x1000)]
    result = _symbolic_result_with_deref_and_warning()
    utils.output_ropchains([chain], 'json', exhaustive=True,
                           symbolic_report=lambda: result)
    data = json.loads(capsys.readouterr().out)
    assert len(data) == 1
    assert 'chain' in data[0] and 'symbolic' in data[0]
    assert data[0]['symbolic']['aliasing_warnings']


def test_output_ropchains_json_shape_unchanged_without_symbolic(x64, capsys):
    ''' Without a symbolic getter the JSON stays a bare list of chains. '''
    chain = [make_gadget(b'\x58\xc3', 0x1000)]
    utils.output_ropchains([chain], 'json', exhaustive=True)
    data = json.loads(capsys.readouterr().out)
    assert isinstance(data[0], list)   # a chain, not a {chain, symbolic} record


def test_output_ropchains_reads_result_per_chain(x64, capsys):
    ''' The getter is read once per chain (between pulls), so exhaustive output
        pairs each chain with the result current at the moment it was produced. '''
    seen = []
    holder = {'result': None}

    def gen():
        for vaddr, reached in ((0x1000, True), (0x2000, False)):
            holder['result'] = SymbolicResult(base=0x7ffffff00000, reached=reached)
            yield [make_gadget(b'\xc3', vaddr)]

    def getter():
        seen.append(holder['result'].reached)
        return holder['result']

    utils.output_ropchains(gen(), 'text', exhaustive=True, symbolic_report=getter)
    assert seen == [True, False]
