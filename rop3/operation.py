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

from __future__ import annotations

import re
import copy
import dataclasses
from itertools import product

from rop3.arch import arch_singleton

import rop3.debug as debug
import rop3.parser as parser

from .gadget import Gadget

# Abstract operand placeholders: operation operands op1, op2, op3, ..., generic
# register slots REG1, REG10, ..., and TMP_REG scratch temporaries (TMP_REG,
# TMP_REG1, ...) that an operation drops once it ends (see GadFinder.classify_
# ropchain / RopChain._assemble_sequential).
_ABSTRACT_RE = re.compile(r'^(op\d+|REG\d+|TMP_REG\d*)$')


def is_abstract_name(name) -> bool:
    return isinstance(name, str) and bool(_ABSTRACT_RE.match(name))


def is_immediate(value) -> bool:
    ''' Whether a value is a numeric immediate (e.g. 8, '8', '0x10', '#0', -1)
        rather than a register name. '''
    if isinstance(value, int):
        return True
    try:
        int(str(value).lstrip('#'), 0)
        return True
    except (ValueError, TypeError):
        return False


# --- Operation matching ---------------------------------------------------
#
# Match single-gadget realizations of an operation against a gadget list. The
# operation's operands are given positionally as `operands` = [op1, op2, op3,
# ...] (an operation has 1, 2 or 3 of them); a value of None leaves that operand
# unconstrained (matches any register). Callers resolve a ROPLang name to its
# OperationDef (via the parser) before calling, so this module never does name
# lookups for matching.

def match_gadgets(defn: OperationDef, operands: list | None,
                  gadgets: list[Gadget], reject_clobbered: bool = True) -> list[Gadget]:
    ''' Gadgets whose instructions realize `defn` with the given positional
        operands. The operation's instructions must be a consecutive run, the
        first sitting right after the architecture's frame prologue
        (Set.iter_matches).

        With `reject_clobbered` (the default), a gadget is discarded when its
        destination register is overwritten before the terminator (a
        "contradictory" gadget that does not actually realize the operation),
        via Gadget.result_clobbered -- before the (more expensive) annotation. '''
    if not defn.available:
        reason = defn.unavailable_reason or 'not available for this architecture'
        raise parser.OperationNotAvailable(f'{defn.name}: {reason}')

    bindings = _operand_bindings(operands)
    ret: list[Gadget] = []
    if not gadgets:
        return ret

    # The values the operation's destination roles bind to (an unbound dst role
    # keeps its opN name), used to refuse the reg->imm substitution on a
    # destination operand (see Operand.is_equal / _mark_dst_operands).
    dst_values = {bindings.get(r, r) for r in defn.dst_roles}

    for real in defn.realizations:
        # Realizations must be single gadgets (no references)
        if not real.is_single_gadget:
            continue
        set_ = real.links[0].bound(bindings)
        _mark_dst_operands(set_, dst_values)
        for gadget in gadgets:
            for binds, indices in set_.all_matches(gadget.decodes, gadget.frame):
                if reject_clobbered and gadget.result_clobbered(
                        indices, _destination_registers(defn, bindings, binds)):
                    continue
                # An operation's inputs must survive to the matched run: reject a
                # gadget whose earlier (in-frame) instructions overwrite a source.
                if gadget.input_clobbered(
                        indices, _source_registers(defn, bindings, binds)):
                    continue
                ret.append(_annotate(defn, bindings, gadget, binds))

    return ret


def _operand_bindings(operands: list | None) -> dict:
    ''' Map the positional operands to op1/op2/... slots, dropping None
        (unconstrained) operands. '''
    bindings: dict = {}
    for i, value in enumerate(operands or ()):
        if value is not None:
            bindings[f'op{i + 1}'] = value
    return bindings


def _as_register(bindings: dict, name, binds: dict):
    ''' The concrete register bound to an operand name, following one level of
        placeholder indirection (opN -> free REGn -> concrete). None if the
        operand is an immediate or is unbound. '''
    arch = arch_singleton.arch
    val = bindings.get(name, name)
    if isinstance(val, str) and is_abstract_name(val):
        val = binds.get(val, val)
    if not isinstance(val, str) or is_abstract_name(val) or is_immediate(val):
        return None
    return arch.normalize_reg(val)


def _as_operand(bindings: dict, name, binds: dict):
    ''' Display value bound to an operand name: a concrete register (like
        _as_register) or, when the operand bound to a numeric literal, that
        immediate formatted as a string. None if the operand is an unbound
        placeholder or is unused. '''
    val = bindings.get(name, name)
    if isinstance(val, str) and is_abstract_name(val):
        val = binds.get(val, val)
    if isinstance(val, str) and is_abstract_name(val):
        return None                             # still an unbound placeholder
    if is_immediate(val):
        return _format_imm(val)
    if isinstance(val, str):
        return arch_singleton.arch.normalize_reg(val)
    return None


def _format_imm(val) -> str:
    ''' Render an immediate the way the disassembly does: small magnitudes in
        decimal (e.g. -1), larger ones in hex (e.g. 0x1000). '''
    n = int(str(val).lstrip('#'), 0) if not isinstance(val, int) else val
    return str(n) if -256 < n < 256 else hex(n)


def _destination_registers(defn: OperationDef, bindings: dict, binds: dict) -> set:
    ''' The concrete destination register(s) the operation writes, under the
        given match bindings. Handed to Gadget.result_clobbered to reject
        gadgets that overwrite the result before returning. '''
    return {r for r in (_as_register(bindings, n, binds) for n in defn.dst_roles) if r}


def _source_registers(defn: OperationDef, bindings: dict, binds: dict) -> set:
    ''' The concrete source register(s) the operation reads, under the given
        match bindings. Handed to Gadget.input_clobbered to reject a gadget that
        overwrites one of those inputs before the matched run (e.g. a framed
        gadget that zeroes a register the operation then adds). '''
    return {r for r in (_as_register(bindings, n, binds) for n in defn.src_roles) if r}


def _mark_dst_operands(set_, dst_values: set) -> None:
    ''' Flag each operand of the (already bound) pattern that sits in a
        destination role, so Operand.is_equal refuses the reg->imm substitution
        for it. An operand's current name (`reg`) equals the bound value of a
        dst role when it is one -- bound() renames an abstract operand to its
        bound value, and dst_values is computed with the same binding. '''
    for item in set_.items:
        for operand in item.operands:
            operand.is_dst_role = operand.reg in dst_values


def _annotate(defn: OperationDef, bindings: dict, gadget: Gadget, binds: dict) -> Gadget:
    ''' Annotate a copy so the shared input gadget is not mutated. '''
    def as_register(name):
        return _as_register(bindings, name, binds)

    matched = dataclasses.replace(gadget, op=defn.name)
    # dst/src register sets come from the operation's role metadata (which
    # operands it writes / reads); the two solver slots are just op1 and op2.
    matched.dst = {r for r in map(as_register, defn.dst_roles) if r}
    matched.src = {r for r in map(as_register, defn.src_roles) if r}
    matched.intends_memory_write = defn.writes_memory
    matched.slot_op1 = as_register('op1')
    matched.slot_op2 = as_register('op2')
    matched.disp_op1 = _as_operand(bindings, 'op1', binds)
    matched.disp_op2 = _as_operand(bindings, 'op2', binds)
    matched.calculate_side_effects()
    return matched


# --- Operation realization ------------------------------------------------
#
# Operations are *defined* with N named operands (opN), but a ROP chain is
# *constructed* only from 2-operand primitives. `realize` resolves an operation
# into a flat list of 2-operand primitive steps:
#
#   - a "primitive" operation (all realizations are single gadgets) becomes one
#     step referencing that operation; its alternative single-gadget
#     realizations are matched later by match_gadgets;
#   - a "compound" operation is flattened by walking its realization's links,
#     recursing into operation references and emitting inline raw-gadget links
#     (e.g. the `leave`/`adc` mnemonics) as synthetic single-gadget primitives.
#
# It lives here (not in ropchain.py) because it works entirely on the operation
# definition structures below; the assembler reaches it via GadFinder.

def _is_primitive(defn) -> bool:
    return bool(defn.realizations) and all(r.is_single_gadget for r in defn.realizations)


def _operand_names(set_) -> list:
    ''' Abstract operand names appearing in a gadget-pattern, in order. '''
    names = []
    for ins in set_.items:
        for op in ins.operands:
            if op.abstract and op.reg not in names:
                names.append(op.reg)
    return names


def _inline_operation_def(set_):
    '''
    Wrap an inline raw-gadget link (a Set of mnemonics used directly inside a
    compound, e.g. `leave` or `adc op1, REG1`) as a synthetic single-gadget
    operation with positional operands op1, op2, ...: operand 0 is the
    destination, all operands count as sources (accumulator-safe). Its operands
    are renamed to op1/op2/... so it matches like any other 2-operand primitive.

    A Set may also declare extra implicit registers via `extra_writes` /
    `extra_reads` (concrete names such as 'rflags').

    Returns (defn, original_names), the original operand names in position order.
    '''
    names = _operand_names(set_)
    rename = {orig: f'op{i + 1}' for i, orig in enumerate(names)}
    positional = list(rename.values())
    renamed = set_.renamed(rename)
    mnemonic = renamed.items[0].mnemonic if renamed.items else 'inline'
    dst_roles = positional[:1] + list(set_.extra_writes)
    src_roles = positional + list(set_.extra_reads)
    defn = OperationDef(mnemonic, operands=len(positional),
                        dst_roles=dst_roles, src_roles=src_roles)
    real = Realization()
    real.add(renamed)
    defn.add(real)
    return defn, names


def _primary_operands(defn, binding):
    ''' Preserve positional slots independently of their read/write roles.
        A comparison writes flags but still takes op1 and op2 as inputs. '''
    return binding.get('op1'), binding.get('op2')


def _format(op, op1, op2) -> str:
    inside = '' if op1 is None else str(op1)
    if op2 is not None:
        inside += f', {op2}'
    return f'{op}({inside})'


def _resolve_ref(name: str) -> OperationDef:
    ''' Resolve a referenced operation name to its definition during
        realization, raising a clear error for the recursive case. Realization
        is a traversal of the operation catalog by name, so it consults the
        parser here. '''
    try:
        return parser.Parser().get_op(name)
    except parser.ParserException as exc:
        raise parser.ParserException(f'{name}: undefined operation referenced') from exc


def realize(defn: OperationDef, binding: dict, _depth: int = 0) -> list[list[dict]]:
    '''
    Realize an operation definition into its alternative realizations, each a
    flat list of 2-operand primitive steps. A compound operation yields one
    chain per realization, and one per combination of its operation references'
    own alternatives (cartesian product): every possibility is a distinct ROP
    chain. A primitive yields a single chain of one step (its single-gadget
    realizations are matched later by match_gadgets).

    Nested operation references are resolved by name against the parser catalog;
    a missing one raises parser.ParserException, which
    GadFinder.expand_operation translates to RopChainNotFound.

    `_depth` is only for indenting the --verbose expansion trace and is set by
    the recursive calls; callers pass the default.
    '''
    op = defn.name
    # The expansion trace is built only under --verbose; guarding on `verbose`
    # keeps the f-strings and _describe_link/_fmt_binding calls off the hot path.
    verbose = debug.is_verbose()
    pad = '  ' * _depth   # verbose-trace indentation for this recursion level

    if _is_primitive(defn):
        op1, op2 = _primary_operands(defn, binding)
        step = _format(op, op1, op2)
        if verbose:
            debug.info(f'{pad}expand {op}({_fmt_binding(binding)}): primitive -> {step}')
        return [[{'data': step, 'op': op, 'defn': defn,
                  'op1': op1, 'op2': op2}]]

    if verbose:
        debug.info(f'{pad}expand {op}({_fmt_binding(binding)}): compound, '
                   f'{len(defn.realizations)} realization(s)')
    chains: list[list[dict]] = []
    for ridx, real in enumerate(defn.realizations):
        if verbose:
            debug.info(f'{pad}  realization #{ridx}: '
                       f'[{" ; ".join(_describe_link(link) for link in real.links)}]')
        # Each link contributes a list of alternative sub-chains; the cartesian
        # product over the links yields this realization's chains.
        link_alternatives = []
        for link in real.links:
            if isinstance(link, OpRef):
                sub_binding = {slot: binding.get(expr, expr)
                               for slot, expr in link.bindings.items()}
                link_alternatives.append(
                    realize(_resolve_ref(link.name), sub_binding, _depth + 2))
            else:   # inline Set
                syn, names = _inline_operation_def(link)
                # Step operand values are the resolved original operands, in the
                # same positional order as the synthetic op's op1/op2.
                values = [binding.get(name, name) for name in names]
                op1 = values[0] if len(values) > 0 else None
                op2 = values[1] if len(values) > 1 else None
                inline_step = _format(syn.name, op1, op2)
                if verbose:
                    debug.info(f'{pad}    inline gadget -> {inline_step}')
                link_alternatives.append([[{'data': inline_step,
                                            'op': syn.name, 'defn': syn,
                                            'op1': op1, 'op2': op2}]])
        if any(not alt for alt in link_alternatives):
            if verbose:
                debug.info(f'{pad}  realization #{ridx}: dropped '
                           '(a link is not realizable on this architecture)')
            continue   # some link cannot be realized on this architecture
        for combo in product(*link_alternatives):
            chain = [step for part in combo for step in part]
            if verbose:
                debug.info(f'{pad}  chain: {" ; ".join(s["data"] for s in chain)}')
            chains.append(chain)

    if verbose:
        debug.info(f'{pad}expand {op}: -> {len(chains)} chain(s)')
    return chains


def _fmt_binding(binding: dict) -> str:
    ''' Compact `slot=value` view of an operand binding for verbose traces. '''
    return ', '.join(f'{slot}={value}' for slot, value in binding.items())


def _describe_link(link) -> str:
    ''' One-line description of a realization link for the verbose trace: an
        operation reference with its bindings, or an inline gadget's mnemonics. '''
    if isinstance(link, OpRef):
        args = ', '.join(f'{slot}={expr}' for slot, expr in link.bindings.items())
        return f'{link.name}({args})'
    return ' ; '.join(ins.mnemonic for ins in link.items)


class OperationDef:
    '''
    Parsed definition of a ROPLang operation for the current architecture: its
    operand arity, which operands it writes (dst_roles) / reads (src_roles) for
    side-effect accounting, and the list of alternative realizations (each a
    chain of gadget-patterns and operation references).
    '''
    def __init__(self, name, operands=0, dst_roles=None, src_roles=None,
                 available=True, unavailable_reason=None):
        self.name = name
        self.operands = operands
        self.dst_roles = list(dst_roles or [])
        self.src_roles = list(src_roles or [])
        self.realizations: list[Realization] = []
        # Whether this operation is realizable on the current architecture.
        # A YAML `<arch>: {available: false}` marks it unavailable (see parser).
        self.available = available
        self.unavailable_reason = unavailable_reason
        # Set for a `raw(...)` chain step (RopChain._parse_raw_line):
        # `literal_gadgets`, filled in by RopChain.search once binaries are
        # available, holds the candidates found by GadFinder.find_raw_gadgets
        # (a direct forward scan, independent of the normal backward gadget
        # scan) -- scoped to this one step only (see GadFinder._match_primitives).
        # A raw gadget carries no ret/branch terminator requirement.
        self.literal_gadgets: list = None
        # The (binaries, base, arch, raw, bad-byte) key the cached
        # literal_gadgets were resolved for; a different key must rescan so the
        # same parsed step reused across searches does not return stale
        # candidates (RopChain._resolve_raw_gadgets).
        self.literal_gadgets_key = None

    def add(self, realization):
        self.realizations.append(realization)

    @property
    def writes_memory(self) -> bool:
        ''' Whether this operation stores to memory by construction: one of its
            single-gadget realizations has a memory-destination operand -- a
            `[X]` whose base X is a destination role (`st`: `mov [op1], op2`,
            op1 in dst_roles). Such a store is the operation's intended effect,
            so the symbolic validator reports it apart from unexpected side
            effects (see symbolic.SymbolicMemoryAccess.is_intended_write). A
            load's memory *source* (`ld`: `mov op1, [op2]`) is a read, not a
            write, and does not qualify. '''
        for real in self.realizations:
            for link in real.links:
                if not isinstance(link, Set):
                    continue
                for insn in link.items:
                    for operand in insn.operands:
                        if operand.is_mem() and operand.reg in self.dst_roles:
                            return True
        return False

    def mark_unavailable(self, reason=None):
        ''' Flag this operation as not realizable on the current architecture. '''
        self.available = False
        self.unavailable_reason = reason

    def add_realization(self, links):
        '''
        Append a realization built from neutral link data, so callers (the
        format parsers) construct definitions through OperationDef alone and
        never touch the internal Realization/Set/OpRef/Instruction/Operand
        nodes. `links` is an ordered list; each link is either:

          {'gadget': [{'mnemonic': str, 'operands': [str, ...]}, ...],
           'writes': [...], 'reads': [...]}   -- instructions of one gadget
          {'opref': str, 'bindings': {slot: value, ...}}  -- reuse another op
        '''
        real = Realization()
        for link in links:
            if 'opref' in link:
                real.add(OpRef(link['opref'], link.get('bindings') or {}))
                continue
            s = Set()
            for insn in link['gadget']:
                ins = Instruction(insn['mnemonic'])
                for operand in insn.get('operands') or ():
                    ins.add(Operand(operand))
                s.add(ins)
            s.extra_writes = list(link.get('writes') or [])
            s.extra_reads = list(link.get('reads') or [])
            real.add(s)
        self.realizations.append(real)


class Realization:
    ''' One alternative realization: an ordered chain of links, each either a
        Set (a gadget-pattern of consecutive instructions) or an OpRef. '''
    def __init__(self):
        self.links: list = []

    def add(self, link):
        self.links.append(link)

    @property
    def is_single_gadget(self) -> bool:
        return len(self.links) == 1 and isinstance(self.links[0], Set)


class OpRef:
    ''' A step that reuses another operation, binding its operands. '''
    def __init__(self, name, bindings):
        self.name = name
        self.bindings = dict(bindings)   # sub-op operand -> outer operand/value


class Set:
    ''' A gadget-pattern: consecutive instructions matched within one gadget. '''
    def __init__(self):
        self.items = []
        self.extra_writes: list = []
        self.extra_reads: list = []

    def __str__(self):
        return ' ; '.join(str(item) for item in self.items)

    def add(self, item):
        self.items.append(item)

    def bound(self, bindings: dict) -> "Set":
        ''' A copy with the given operand names bound to concrete values. Each
            operand is bound once by its own name, so binding an operand to a
            value that happens to be another operand's name cannot cascade
            (e.g. {op1: op2, op2: op3} yields `op2, op3`, not `op3, op3`). '''
        clone = copy.deepcopy(self)
        for item in clone.items:
            for operand in item.operands:
                name = operand.reg
                if operand.abstract and name in bindings:
                    operand.set_binding(name, bindings[name])
        return clone

    def renamed(self, mapping: dict) -> "Set":
        ''' A copy with abstract operand names remapped (e.g. REG1 -> op2). '''
        clone = copy.deepcopy(self)
        for item in clone.items:
            for operand in item.operands:
                if operand.abstract and operand.reg in mapping:
                    operand.reg = mapping[operand.reg]
        return clone

    def all_matches(self, decodes, frame=None):
        ''' Every (bindings, indices) at which this pattern matches -- one per
            matchable body position, so each restored register in a frame is a
            separate operation (`ld ra ; ld s0 ; ld s1 ; ld s7 ; ret` yields
            `lc(s0)`, `lc(s1)` and `lc(s7)`). See `iter_matches` for the
            anchoring rules. '''
        return list(self.iter_matches(decodes, frame))

    def iter_matches(self, decodes, frame=None):
        '''
        Match this pattern against a gadget's decoded instructions, yielding
        (bindings, indices) for every anchor at which it matches. The pattern
        instructions must be adjacent (`push src ; pop dst`, not with a `nop`
        between), and an operation never anchors *on* a framing instruction.

        `frame` is the per-instruction framing mask (parallel to `decodes`,
        True on prologue/terminator instructions). It drives a two-phase walk:

          * Before any framing instruction, an operation may anchor only at the
            gadget's first instruction -- no junk may precede it. On x86 the
            whole body is "before the frame" (only the terminator is framed), so
            only this phase applies.
          * Once a framing instruction has been passed, any body instruction
            matches in any order, so a register-restore frame yields one match
            per restored register. This phase is suppressed unless the gadget
            opens with the prologue (`frame[0]`); pre-prologue junk would run
            unaccounted for.

        Either way the backward scan also emits the junk-free window as its own
        gadget, so nothing is lost. When `frame` is None (a synthetic gadget) it
        is derived here (terminator plus any return-address restore).

        Yielded `indices` are the matched instructions' (contiguous) positions,
        used by Gadget.result_clobbered; `all_matches` collects them into a list.
        The behavioural cases are pinned in tests/test_operation.py and
        tests/test_search.py.
        '''
        if not self.items:
            yield ({}, [])
            return

        n = len(decodes)
        k = len(self.items)
        if n < k:
            return

        if frame is None:
            # No mask supplied (a synthetic gadget built without a scan): derive
            # the same one the scans build inline -- the terminator (last) plus
            # any stacked return-address restore.
            rra = arch_singleton.arch.restores_return_address
            last = len(decodes) - 1
            frame = tuple(i == last or rra(insn) for i, insn in enumerate(decodes))

        # Junk before the prologue is never allowed. If the gadget does not
        # begin with a framing instruction, every instruction ahead of the frame
        # is junk relative to an operation matched *inside* the frame, so
        # in-frame anchors are suppressed: only an operation at the gadget's
        # first instruction (ahead of the frame) may match. The backward scan
        # emits the junk-free window -- the one that starts at the prologue --
        # separately, so no coverage is lost.
        no_pre_frame_junk = frame[0]
        entered_frame = False    # has a framing instruction been passed yet?
        for anchor in range(n - k + 1):
            # An operation anchors on a body instruction only, and either at the
            # gadget's start (no junk before it) or once inside a junk-free frame.
            if not frame[anchor] and (anchor == 0 or (entered_frame and no_pre_frame_junk)):
                # The matched run spans [anchor, anchor + k). It may cover the
                # gadget's own terminator (the last instruction -- a raw verbatim
                # pattern legitimately ends on it), but never a *prologue*: a
                # framing instruction before the end. So `push op2 ; pop op1`
                # must not realize mov(rbx, rax) by swallowing the JOP prologue
                # `pop rbx` in `push rax ; pop rbx ; jmp rbx`.
                last = n - 1
                if not any(frame[i] and i != last for i in range(anchor + 1, anchor + k)):
                    matched = self._match_run(decodes, anchor)
                    if matched is not None:
                        yield (matched[1], matched[2])
            if frame[anchor]:
                entered_frame = True

    def matches_exactly(self, decodes):
        ''' Whether `decodes` is exactly this pattern, position for position --
            no anchoring/frame skipping, just an exact-length equality check.
            Used by GadFinder.find_raw_gadgets (the `raw(...)` chain-step
            scan) to test a candidate window with no gadget/frame concept
            involved. Returns the (bindings, indices) `_match_run` would, or
            None when the lengths differ or the pattern does not match. '''
        if len(decodes) != len(self.items):
            return None
        return self._match_run(decodes, 0)

    def _match_run(self, decodes, start):
        ''' Match the pattern as a consecutive run anchored at `start`. Returns
            (True, bindings, indices) on success, or None. '''
        bindings: dict = {}
        indices = []
        for offset, item in enumerate(self.items):
            (equal, binds) = item.is_equal(decodes[start + offset])
            if not equal:
                return None
            for name, val in binds.items():   # fold in per-instruction bindings
                if name in bindings and bindings[name] != val:
                    return None               # conflicting operand reassignment
                bindings[name] = val
            indices.append(start + offset)
        return (True, bindings, indices)


class Instruction:
    def __init__(self, mnemonic):
        self.mnemonic = mnemonic
        self.operands = []

    def __str__(self):
        operands = ', '.join(str(operand) for operand in self.operands)
        return f'{self.mnemonic} {operands}'

    def add(self, operand):
        self.operands.append(operand)

    def set_binding(self, name, value):
        for operand in self.operands:
            operand.set_binding(name, value)

    def is_equal(self, decode):
        if self.mnemonic != decode.mnemonic:
            return (False, {})
        if len(self.operands) != len(decode.operands):
            return (False, {})

        bindings: dict = {}
        for myoperand, operand in zip(self.operands, decode.operands):
            (equal, bind) = myoperand.is_equal(decode, operand)
            if not equal:
                return (False, {})
            if bind is not None:
                name, val = bind
                if name in bindings and bindings[name] != val:
                    return (False, {})
                bindings[name] = val

        return (True, bindings)


class Operand:
    '''
    A pattern operand. It is one of:
      - a register (abstract placeholder like op1/REG1, or a concrete reg name),
      - a memory reference [base] (abstract or concrete base), or
      - an immediate (numeric, optionally written #NN as in ARM/RISC-V asm).
    '''
    def __init__(self, operand):
        self.mem = False
        self.abstract = False
        self.wildcard = False
        self.reg = None
        self.imm = None
        # Whether this operand sits in a destination role of its operation
        # (set by operation._mark_dst_operands after binding). A destination may
        # never bind to an immediate, so the reg->imm substitution is refused for
        # it. Default False (e.g. verbatim raw gadgets, which never substitute).
        self.is_dst_role = False
        self._parse(operand)

    def __str__(self) -> str:
        if self.wildcard:
            return self.WILDCARD
        if self.is_mem():
            return f'[{self.reg}]'
        if self.is_imm():
            return str(self.imm)
        return str(self.reg)

    #: Pattern token for a wildcard operand (matches anything, binds nothing).
    WILDCARD = 'ANY'

    def _parse(self, operand):
        if operand is None or str(operand) == self.WILDCARD:
            self.wildcard = True
            return
        s = str(operand)
        if s.startswith('[') and s.endswith(']'):
            self.mem = True
            s = s[1:-1]

        if not self.mem:
            imm = self._try_imm(s)
            if imm is not None:
                self.imm = imm
                return

        self.reg = s
        self.abstract = is_abstract_name(s)

    def _try_imm(self, value):
        try:
            return self._parse_imm(value)
        except (ValueError, TypeError):
            return None

    def _parse_imm(self, value):
        if isinstance(value, int):
            return value
        value = str(value)
        if value.startswith('#'):
            value = value[1:]
        return int(value, 0)

    def is_reg(self) -> bool:
        return not self.mem and not self.wildcard and self.imm is None

    def is_mem(self) -> bool:
        return self.mem

    def is_imm(self) -> bool:
        return not self.mem and self.imm is not None

    def set_binding(self, name, value):
        ''' Bind this operand if it is the abstract placeholder `name`.
            Binding to another placeholder (a free chain variable such as REG1)
            keeps the operand abstract so the ROP-chain solver can resolve it. '''
        if not self.abstract or self.reg != name:
            return
        imm = None if self.mem else self._try_imm(value)
        if imm is not None:
            self.imm = imm
            self.reg = None
            self.abstract = False
        else:
            self.reg = str(value)
            self.abstract = is_abstract_name(value)

    def is_equal(self, decode, operand):
        arch = arch_singleton.arch

        # A wildcard matches any operand and binds nothing.
        if self.wildcard:
            return (True, None)

        if not arch.operand_is_unmodified(operand):
            return (False, None)

        # A generic register operand may match an immediate (reg -> imm subst),
        # but never a memory operand (a load address is not an immediate) and
        # never a destination operand (you cannot write a result into an
        # immediate -- and binding a dst to an immediate would empty the
        # contradictory-gadget guard's destination set).
        if self.abstract and self.is_reg() and not self.is_dst_role \
                and operand.type == arch.op_imm:
            return (True, (self.reg, operand.value.imm))

        if self.is_mem():
            if operand.type != arch.op_mem:
                return (False, None)
            base = decode.reg_name(operand.value.mem.base)
            if self.abstract:
                if not self._alias_ok(arch, base):
                    return (False, None)
                return (True, (self.reg, arch.normalize_reg(base)))
            return (arch.concrete_reg_equal(base, self.reg), None)

        if self.is_imm():
            if operand.type != arch.op_imm:
                return (False, None)
            return (operand.value.imm == self.imm, None)

        # register operand
        if operand.type != arch.op_reg:
            return (False, None)
        reg = decode.reg_name(operand.value.reg)
        if self.abstract:
            if not self._alias_ok(arch, reg):
                return (False, None)
            return (True, (self.reg, arch.normalize_reg(reg)))
        return (arch.concrete_reg_equal(reg, self.reg), None)

    @staticmethod
    def _alias_ok(arch, reg) -> bool:
        ''' Whether a concrete register may fill an abstract operand. By default
            only full (canonical-width) registers qualify; with register aliases
            enabled, sub-registers (al, ax, eax) qualify too and are normalized
            to their full register for assignment and side effects. '''
        return arch_singleton.allow_reg_aliases or arch.is_valid_abstract_reg(reg)
