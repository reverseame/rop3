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

import re
from collections import Counter
from itertools import count
from typing import Iterator

import rop3.debug as debug
import rop3.utils as utils

from rop3.arch import arch_singleton, PayloadUnsupported

from .gadget import Gadget, heuristic_basic_count
from .operation import OperationDef, is_immediate, is_abstract_name

from .symbolic import SymbolicAnalyzer

'''
Matches an operation line with an arbitrary number of comma-separated operands:

    neg(reg1)              -> OP: neg, ARGS: 'reg1'
    mov(reg3, reg2)        -> OP: mov, ARGS: 'reg3, reg2'
    gcf-ltc(r1, r2, r3)    -> OP: gcf, ARGS: 'r1, r2, r3'
    sub(rax, -1)           -> OP: sub, ARGS: 'rax, -1'
'''
REGEX_OP = re.compile(
    r'^(?P<OP>[a-zA-Z0-9-]+)'
    r'\((?P<ARGS>[^)]*)\)'
    r'(?:\s*;.*)?$'
)
COMMENT = re.compile(r'^(?:\s*;.*)?$')

'''
Matches an explicit inline gadget: a verbatim instruction sequence, matched as
written with no ret/branch terminator requirement (include a terminator among
the mnemonics if you want one):
    raw([mnemonic, ...], [operands], [dst regs], [src regs])
'''
REGEX_RAW = re.compile(r'^\s*raw\s*\(')

# Base for the fresh internal names --legacy-ropchain's free(NAME) rename pass
# hands out to a post-free reuse of a name. Distinct from
# gadfinder._FRESH_SLOT_BASE (9000000) so the two fresh-name spaces never
# collide within one run.
_LEGACY_FREE_SLOT_BASE = 9500000


def _is_generic_slot(key) -> bool:
    ''' Whether `key` is a generic register-slot name (regN/REGn, or a TMP_REG
        scratch temporary) rather than a concrete register or None. '''
    if key is None or not isinstance(key, str):
        return False
    return key.lower().startswith('reg') or key.upper().startswith('TMP_REG')


def _is_concrete_reg(key) -> bool:
    ''' A register named explicitly in the chain: a str that is neither a
        generic slot nor an immediate. Such a register is treated as a slot
        already resolved to itself (see RopChain._slot_bindings). '''
    return (isinstance(key, str) and key != ''
            and not _is_generic_slot(key) and not is_immediate(key))


def _canonical_slot_key(name):
    ''' The live-map key for an operand: a generic slot keeps its literal name;
        a concrete register folds to its normalized form, so eax/rax are one
        slot and `free(rax)` releases a reservation first made for `eax`. '''
    return arch_singleton.arch.normalize_reg(name) if _is_concrete_reg(name) else name


class RopChain:
    '''
    Class to construct a rop chain
    '''
    def __init__(self, gadfinder):
        self.gadfinder = gadfinder
        self._analyzer = SymbolicAnalyzer()
        self.last_symbolic_result = None
        self.last_payload = None

    def search_from_files(self, binaries: list[str], ropfile, base=None, badchars=None,
                          badchar_bytes=None, arch=None, symbols=False,
                          symbolic=False, legacy=False, raw=False,
                          alias_window=None, output_payload=False) -> Iterator[list[Gadget]]:
        gadgets = self.gadfinder.find(binaries, base=base, badchars=badchars,
                                      badchar_bytes=badchar_bytes, arch=arch, symbols=symbols,
                                      raw=raw)
        return self.search_from_gadgets(gadgets, ropfile, symbolic=symbolic, legacy=legacy,
                                        binaries=binaries, base=base, badchars=badchars,
                                        badchar_bytes=badchar_bytes, arch=arch, raw=raw,
                                        alias_window=alias_window, output_payload=output_payload)

    def search_from_gadgets(self, gadgets, ropfile, symbolic=False, legacy=False,
                            binaries=None, base=None, badchars=None,
                            badchar_bytes=None, arch=None, raw=False,
                            alias_window=None, output_payload=False) -> Iterator[list[Gadget]]:
        ropchain = self._parse_ropfile(ropfile)
        return self.search(gadgets, ropchain, symbolic=symbolic, legacy=legacy,
                           binaries=binaries, base=base, badchars=badchars,
                           badchar_bytes=badchar_bytes, arch=arch, raw=raw,
                           alias_window=alias_window, output_payload=output_payload)

    def search(self, gadgets, ropchain, prune_equivalent=True,
               symbolic=False, legacy=False, binaries=None, base=None,
               badchars=None, badchar_bytes=None, arch=None, raw=False,
               alias_window=None, output_payload=False) -> Iterator[list[Gadget]]:
        '''
        `ropchain` is the parsed request: a list of steps ({op, operands}), or
        a `free(NAME)` directive step ({op: 'free', free: NAME}) releasing a
        generic register-slot name. The gadfinder classifies it into
        realizations -- one per compound-operation alternative -- each a list
        of (primitive_step, gadgets) pairs plus the free directives' positions
        among them; every realization is resolved and assembled by `_assemble`.

        `legacy` selects the pre-`free` global register-slot resolution: a
        generic name (e.g. REG1) is one identity for the whole chain (`Tree`),
        and `free` is only approximated by a parse-time rename
        (`_rewrite_legacy_frees`). The default (order-aware `_assemble_sequential`)
        lets `free(NAME)` truly release NAME partway through the chain.

        When `symbolic` is set (and Triton is available), each assembled chain
        is symbolically executed as a final validation step before it is
        yielded. Disabled by default -- it's an opt-in extra validation pass,
        not required to assemble a chain.

        `binaries`/`base`/`badchars`/`badchar_bytes`/`arch` are only consulted
        when `ropchain` contains a `raw(...)` step: they drive
        GadFinder.find_raw_gadgets, the direct scan that step's candidates come
        from (see `_resolve_raw_gadgets`). Without `binaries`, a `raw(...)` step
        degrades to matching only against `gadgets` as given -- which is what
        lets a caller with no file access (e.g. a hand-built `gadgets` list in a
        unit test) still exercise it.
        '''
        self._check_free_usage(ropchain)
        if legacy:
            ropchain = self._rewrite_legacy_frees(ropchain)
        self._resolve_raw_gadgets(ropchain, binaries, base, badchars,
                                  badchar_bytes, arch, raw, gadgets=gadgets)
        realizations = self.gadfinder.classify_ropchain(gadgets, ropchain, legacy=legacy)
        found = False
        for bundle, free_events in realizations:
            steps = [step for step, _ in bundle]
            try:
                for solution in self._assemble(bundle, prune_equivalent, free_events, legacy):
                    found = True
                    self._symbolic_check(solution, symbolic, alias_window)
                    self._payload_check(solution, steps, output_payload)
                    yield solution
            except RopChainNotFound:
                continue
        if not found:
            raise RopChainNotFound('no suitable ropchain combination found')

    def _symbolic_check(self, solution: list[Gadget], symbolic: bool,
                        alias_window=None) -> None:
        '''
        Final step: symbolically execute the assembled chain, record the stack
        layout / memory accesses it needs, and confirm control reaches the last
        gadget. The full memory report (stack layout, dereferences, writes,
        aliasing warnings) is stored on `last_symbolic_result` and printed by
        the output layer *after* the chain -- always, not only under --verbose
        (see utils.output_ropchains). Here we only surface the always-on summary
        warnings so they appear even for machine-readable output formats.
        '''
        self.last_symbolic_result = None
        if not symbolic:
            return

        result = self._analyzer.analyze_ropchain(solution, alias_window)
        self.last_symbolic_result = result
        if not result.supported:
            debug.info(f'symbolic analysis skipped: {result.error}')
            return
        if result.error:
            debug.warning(result.error)
            return
        if result.aliasing_warnings:
            debug.warning(
                f'concolic emulation flagged {len(result.aliasing_warnings)} '
                'possible memory aliasing/clobber(s): a read may not get the '
                'value the chain intends (see the report for addresses)')
        if result.memory_side_effects:
            debug.warning(
                f'concolic emulation observed {len(result.memory_side_effects)} '
                'memory write(s): the chain has memory side effects (see the '
                'report for addresses and values)')
        if result.pivots:
            debug.warning(
                f'concolic emulation detected {len(result.pivots)} stack '
                'pivot(s): control does not reach the next gadget through the '
                'filled return slot (redirected stack pointer or a chain-fixed '
                'return address)')
        if not result.reached:
            debug.warning('concolic emulation did not reach the final gadget: '
                          'the chain may not transfer control as expected')

    def _payload_check(self, solution: list[Gadget], steps: list[dict],
                       enabled: bool) -> None:
        '''
        Build the ropper-style stack payload for an assembled chain and store it
        on `last_payload` for the output layer (--output-payload), mirroring how
        `_symbolic_check` surfaces `last_symbolic_result`. Does nothing unless
        enabled.

        The payload is the exact linear stack image the chain needs: each gadget
        contributes its address, the words it consumes before its terminator
        (its own pops / `add rsp` padding, from Architecture.payload_frame), and
        -- for a `ret imm` tail -- padding that lands after the *next* gadget's
        address. A `lc` step carrying an optional constant (its payload-only
        second operand) fills the slot of the register it loads; every other
        popped/adjusted word is padding. Words whose stack effect could not be
        determined statically are flagged for manual review.

        `steps` is parallel to `solution` (one primitive step per gadget). If the
        two ever diverge (a legacy-engine edge), constant mapping is skipped and
        every popped word is rendered as padding -- addresses and padding counts
        stay correct regardless.
        '''
        self.last_payload = None
        if not enabled:
            return

        arch = arch_singleton.arch
        try:
            frames = [arch.payload_frame(g) for g in solution]
        except PayloadUnsupported as exc:
            self.last_payload = {'supported': False, 'reason': str(exc)}
            return

        aligned = len(steps) == len(solution)
        word = arch.address_size
        words: list[dict] = []
        prev_frame = None

        for i, gadget in enumerate(solution):
            frame = frames[i]
            # This gadget's address: the first word of the chain, or the word
            # the previous gadget's return terminator pops.
            words.append({'value': gadget.vaddr, 'role': 'gadget',
                          'comment': self._gadget_comment(gadget)})

            # A `ret imm` in the previous gadget discards its trailing padding
            # *after* transferring control here, so those words sit right after
            # this gadget's address on the stack.
            if prev_frame is not None and prev_frame.trailing_pad:
                for _ in range(prev_frame.trailing_pad):
                    words.append({'value': None, 'role': 'padding',
                                  'comment': 'padding (ret imm adjustment)'})

            step = steps[i] if aligned else None
            const = step.get('payload_const') if step else None
            is_lc = bool(step) and step.get('op') == 'lc'
            dst = arch.normalize_reg(gadget.slot_op1) if (is_lc and gadget.slot_op1) else None
            const_placed = False

            for kind, reg in frame.slots:
                if kind == 'pop' and reg is not None and reg == dst and not const_placed:
                    # The word this lc loads into its destination register.
                    const_placed = True
                    if const is not None:
                        words.append({'value': const, 'role': 'value',
                                      'comment': f'{reg} = {hex(const)}'})
                    else:
                        words.append({'value': None, 'role': 'value',
                                      'comment': f'{reg} = <SET VALUE>'})
                elif kind == 'pop' and reg is not None:
                    words.append({'value': None, 'role': 'padding',
                                  'comment': f'padding ({reg})'})
                else:
                    words.append({'value': None, 'role': 'padding',
                                  'comment': 'padding'})

            # An inexact frame consumed an undetermined amount of stack (a
            # leave, pivot, sub rsp, ...). The best-effort slots above cover the
            # determinable prefix; flag the rest so the user verifies it (and
            # knows the following gadget addresses may be misplaced).
            if not frame.exact:
                words.append({'value': None, 'role': 'unknown',
                              'comment': 'gadget has an undeterminable stack '
                                         'effect, verify manually'})

            prev_frame = frame

        self.last_payload = {'supported': True, 'word': word,
                             'endianness': 'little', 'words': words}

    @staticmethod
    def _gadget_comment(gadget: Gadget) -> str:
        ''' The disassembly annotation placed after a gadget-address word. '''
        text = gadget.text_repr
        if getattr(gadget, 'symbol', None):
            text += f'  <{gadget.symbol}>'
        return text

    def _assemble(self, bundle, prune_equivalent, free_events=(), legacy=False) -> Iterator[list[Gadget]]:
        ''' Resolve one realization's register slots and assemble it. `bundle`
            is a list of (primitive_step, classified_gadgets) pairs. `legacy`
            picks the whole-chain Tree-based pipeline (unmodified); otherwise
            the order-aware DFS, using `free_events` (from classify_ropchain)
            to know where among these primitives a free(NAME) directive sits. '''
        if legacy:
            steps = [step for step, _ in bundle]
            ops_gadgets = [gadgets for _, gadgets in bundle]
            tree = Tree(steps, ops_gadgets, self.gadfinder)
            combinations = tree.traverse()
            per_comb = self._build_per_comb_gadgets(steps, combinations, ops_gadgets, prune_equivalent)
            return self._construct_ropchain(steps, per_comb, combinations)
        return self._assemble_sequential(bundle, prune_equivalent, free_events)

    def _assemble_sequential(
        self,
        bundle: list,
        prune_equivalent: bool,
        free_events: list,
    ) -> Iterator[list[Gadget]]:
        '''
        Order-aware assembler (the default engine): register-slot resolution
        and gadget-clobber tracking share one backtracking DFS, walking the
        chain steps in file order. A `live` map (generic name -> concrete
        register) is threaded alongside the clobbered-register Counter:
        picking a gadget for a step tentatively binds any newly-resolved
        generic slot, and a free(NAME) boundary releases NAME from `live` for
        every step from here on, restoring it symmetrically on backtrack -- so
        a later reuse of the same literal name is resolved independently
        instead of being forced to match its earlier identity (compare Tree,
        the --legacy-ropchain equivalent, which has no notion of position and
        so cannot express this).
        '''
        steps = [step for step, _ in bundle]
        sorted_gadgets = [sorted(gadgets, key=heuristic_basic_count) for _, gadgets in bundle]
        n = len(steps)

        frees_at: dict[int, list[str]] = {}
        for boundary, name in free_events:
            frees_at.setdefault(boundary, []).append(_canonical_slot_key(name))

        cache: dict = {}

        def candidates(index, req_op1, req_op2):
            key = (index, None if req_op1 is None else str(req_op1),
                          None if req_op2 is None else str(req_op2))
            if key not in cache:
                filtered = [g for g in sorted_gadgets[index]
                            if (req_op1 is None or str(g.slot_op1) == str(req_op1))
                            and (req_op2 is None or str(g.slot_op2) == str(req_op2))]
                cache[key] = self._prune(filtered) if prune_equivalent else filtered
            return cache[key]

        def requirement(key, live):
            ''' None means "unconstrained": key is concrete (already resolved
                upstream by match_operation/_resolve_operand) or a generic slot
                not currently bound (first use, or freed and not reused yet). '''
            if not _is_generic_slot(key):
                return None
            return live.get(key)

        found_any = False

        def backtrack(index: int, live: dict, clobbered: Counter,
                      chain: list) -> Iterator[list[Gadget]]:
            nonlocal found_any
            freed_here = frees_at.get(index, [])
            saved = {name: live.pop(name) for name in freed_here if name in live}
            try:
                if index == n:
                    found_any = True
                    yield chain.copy()
                    return

                step = steps[index]
                op1_key, op2_key = step.get('op1'), step.get('op2')
                req_op1 = requirement(op1_key, live)
                req_op2 = requirement(op2_key, live)

                for gad in candidates(index, req_op1, req_op2):
                    if any(clobbered.get(reg, 0) > 0 for reg in gad.src):
                        continue

                    proposed = self._slot_bindings(op1_key, op2_key, gad, live)
                    if proposed is None:
                        # This gadget cannot consistently bind the step's generic
                        # slots: it binds one to a non-register (immediate match),
                        # binds the SAME slot name to two different registers
                        # (e.g. xor(REG1, REG1) matched by `xor rax, rbx`), or
                        # would collapse two DISTINCT live slots onto one physical
                        # register (which the clobber tracker cannot model).
                        continue
                    newly_bound = proposed
                    for k, v in newly_bound.items():
                        live[k] = v

                    for reg in gad.side_regs:
                        clobbered[reg] += 1
                    refreshed = {}
                    for reg in gad.dst:
                        if gad.writes_reg(reg):
                            refreshed[reg] = clobbered.get(reg, 0)
                            clobbered[reg] = 0

                    chain.append(gad)
                    yield from backtrack(index + 1, live, clobbered, chain)
                    chain.pop()

                    for reg, old in refreshed.items():
                        clobbered[reg] = old
                    for reg in gad.side_regs:
                        clobbered[reg] -= 1
                    for k in newly_bound:
                        del live[k]
            finally:
                for name, val in saved.items():
                    live[name] = val

        yield from backtrack(0, {}, Counter(), [])
        if not found_any:
            raise RopChainNotFound('no suitable ropchain combination found in DFS')

    def _slot_bindings(self, op1_key, op2_key, gad, live) -> dict | None:
        '''
        The slots this gadget would newly bind for a step (keyed by their
        canonical live-map name), or None if it cannot bind them consistently. A
        slot already in `live` was resolved upstream (candidates() already
        filtered the gadget on it), so it is left alone here. A concrete register
        named explicitly is a slot pre-resolved to itself (value == its own
        register): binding it the same way keeps a generic slot from aliasing a
        register the chain uses explicitly, and vice-versa.

        Rejects (returning None):
          * a slot that resolves to a non-register -- slot value None, i.e. the
            operand matched an immediate; a generic register slot must be a
            concrete register (issue: reg->imm leaking a None binding);
          * the same slot name required to be two different registers at once
            (e.g. both operands are REG1 but the gadget's are rax and rbx);
          * two distinct slots collapsing onto one physical register, whether
            that register is already held by another live slot or is proposed
            for two slots here -- the clobber tracker models one value per
            register, so sharing silently destroys one slot's value;
          * a FREE placeholder slot (REGn / TMP_REG) binding to the stack
            pointer -- it drives the chain's control flow, so letting the solver
            resolve a placeholder to it (e.g. `lc(REG2)` matched by `pop esp`)
            pivots the stack and clobbers the chain itself. This mirrors
            GadFinder.is_abstract_reg, which excludes the SP for the legacy Tree
            engine; the SP stays matchable in gadget search. The pinned pointer
            aliases REG_SP / REG_BP are NOT free placeholders (resolve_reg_alias
            maps them to concrete sp/bp), so an intentional pivot written with
            them -- e.g. jmp/pivot/gsp -- is still allowed.
        '''
        arch = arch_singleton.arch
        proposed: dict = {}
        for k, v in ((op1_key, gad.slot_op1), (op2_key, gad.slot_op2)):
            if not (_is_generic_slot(k) or _is_concrete_reg(k)):
                continue
            key = _canonical_slot_key(k)
            if key in live:
                continue
            if v is None:
                return None                         # slot bound to a non-register
            # A free placeholder is a generic slot the solver may assign to any
            # register; the pinned aliases REG_SP/REG_BP are not (resolve_reg_alias
            # rewrites them), so only genuine placeholders are barred from the SP.
            is_free_slot = (_is_generic_slot(k)
                            and self.gadfinder.resolve_reg_alias(k) == k)
            if is_free_slot and arch.is_stack_pointer(v):
                return None                         # free placeholder -> stack pointer
            if key in proposed:
                if proposed[key] != v:
                    return None                     # same slot, two registers
                continue
            proposed[key] = v
        if not proposed:
            return proposed
        occupied = set(live.values())               # every register held live
        seen: set = set()
        for v in proposed.values():
            if v in occupied or v in seen:
                return None                         # distinct slots, one register
            seen.add(v)
        return proposed

    def _build_per_comb_gadgets(
        self,
        ropchain: list[dict],
        combinations: list[dict],
        ops_gadgets: list[list[Gadget]],
        prune_equivalent: bool,
    ) -> list[list[list[Gadget]]]:
        '''
        For each register combination, produce a per-step gadget list already
        filtered to the combination's concrete slot registers, sorted by
        heuristic_basic_count, and (optionally) pruned of subsumed gadgets. The
        filter+prune result is memoized per (step, req_dst, req_src).
        '''
        sorted_gadgets = [sorted(gl, key=heuristic_basic_count) for gl in ops_gadgets]
        cache: dict = {}

        def build_step(i, req_op1, req_op2):
            key = (i,
                   None if req_op1 is None else str(req_op1),
                   None if req_op2 is None else str(req_op2))
            if key not in cache:
                filtered = [gad for gad in sorted_gadgets[i]
                            if (req_op1 is None or str(gad.slot_op1) == str(req_op1))
                            and (req_op2 is None or str(gad.slot_op2) == str(req_op2))]
                cache[key] = self._prune(filtered) if prune_equivalent else filtered
            return cache[key]

        result = []
        for comb in combinations:
            per_step = []
            for i in range(len(sorted_gadgets)):
                op = ropchain[i]
                req_op1 = comb.get(op.get('op1'))
                req_op2 = comb.get(op.get('op2'))
                per_step.append(build_step(i, req_op1, req_op2))
            result.append(per_step)

        return result

    def _prune(self, gadget_list: list[Gadget]) -> list[Gadget]:
        '''
        Remove gadgets subsumed by an earlier gadget in the list. Assumes all
        gadgets share the same (slot_op1, slot_op2) and are sorted ascending by
        heuristic_basic_count.
        '''
        ret: list[Gadget] = []
        for gad in gadget_list:
            if not any(kept.subsumes(gad) for kept in ret):
                ret.append(gad)
        return ret

    def _construct_ropchain(
        self,
        ops_ropchain: list[dict],
        per_comb_gadgets: list[list[list[Gadget]]],
        combinations: list[dict],
    ) -> Iterator[list[Gadget]]:
        '''
        DFS over per-combination gadget lists. Side effects are tracked with the
        gadgets' dst/src register *sets*: a register a step reads must not be
        clobbered, a register a step writes gets a fresh value (clearing an
        earlier clobber), and a store's address register (read, not written)
        keeps its clobber (issue #36).
        '''
        found_any = False

        for comb, comb_gadgets in zip(combinations, per_comb_gadgets):

            def backtrack(index: int, chain: list[Gadget],
                          clobbered: Counter) -> Iterator[list[Gadget]]:
                if index == len(ops_ropchain):
                    yield chain.copy()
                    return

                for gad in comb_gadgets[index]:
                    if any(clobbered.get(reg, 0) > 0 for reg in gad.src):
                        continue

                    for reg in gad.side_regs:
                        clobbered[reg] += 1
                    refreshed = {}
                    for reg in gad.dst:
                        if gad.writes_reg(reg):
                            refreshed[reg] = clobbered.get(reg, 0)
                            clobbered[reg] = 0

                    chain.append(gad)
                    yield from backtrack(index + 1, chain, clobbered)
                    chain.pop()

                    for reg, old in refreshed.items():
                        clobbered[reg] = old
                    for reg in gad.side_regs:
                        clobbered[reg] -= 1

            for valid_chain in backtrack(0, [], Counter()):
                found_any = True
                yield valid_chain

        if not found_any:
            raise RopChainNotFound('no suitable ropchain combination found in DFS')

    def _parse_ropfile(self, ropfile: str) -> list[dict]:
        ret = []

        data = utils.read_file(ropfile).splitlines()
        for i, line in enumerate(data, start=1):
            if REGEX_RAW.match(line):
                try:
                    ret.append(self._parse_raw_line(line))
                except RawGadgetError as exc:
                    debug.error(f'{ropfile}: Line {i}: {line}: {exc}')
                continue

            match = REGEX_OP.search(line)
            if match:
                op_name = match.group('OP')
                args = match.group('ARGS').strip()
                raw = [a.strip() for a in args.split(',')] if args else []
                if op_name == 'free':
                    try:
                        ret.append(self._parse_free_line(match.group(0), raw))
                    except FreeDirectiveError as exc:
                        debug.error(f'{ropfile}: Line {i}: {line}: {exc}')
                    continue
                operands = self._strip_legacy_commas(op_name, raw)
                step = {
                    'data': match.group(0),
                    'op': op_name,
                    'operands': operands,
                }
                # `lc(reg, const)` takes an optional second argument: the
                # constant it loads. It is payload-only -- it never affects
                # gadget matching (bind_step reads only `lc`'s single operand) --
                # and is surfaced solely by --output-payload.
                if op_name == 'lc' and len(operands) >= 2:
                    try:
                        step['payload_const'] = int(operands[1], 0)
                    except ValueError:
                        debug.error(f'{ropfile}: Line {i}: {line}: '
                                    f"lc constant '{operands[1]}' is not an integer")
                ret.append(step)
            elif COMMENT.search(line):
                pass
            else:
                debug.error(f'{ropfile}: Line {i}: {line}: Unable to parse operation')

        return ret

    @staticmethod
    def _strip_legacy_commas(op_name: str, raw: list[str]) -> list[str]:
        '''
        LEGACY: older ROPLang files used a comma's position to mark an operand's
        role -- a comma *after* the first operand separated dst from src
        (`op(dst, src)`), and a lone source could be written with a comma
        *before* it (`op(, src)`) to push it into the src slot. Operands are now
        purely positional (op1, op2, ...) and a lone operand is always op1, so
        the empty slot such a comma produces is dropped. A comma before the
        first operand is explicitly ignored -- it never shifts the operand into
        op2 -- and warns. Kept only for backward compatibility.
        '''
        if raw and raw[0] == '':
            debug.warning(f'{op_name}: a comma before the first operand is a legacy '
                          f'dst/src marker; it is ignored (operands are positional: '
                          f'op1, op2, ...)')
        elif '' in raw:
            debug.warning(f'{op_name}: an empty operand from a legacy dst/src comma '
                          f'is ignored (operands are positional: op1, op2, ...)')
        return [a for a in raw if a]

    @staticmethod
    def _parse_free_line(data: str, raw_args: list[str]) -> dict:
        '''
        Parse a `free(NAME)` compile-time directive: from here to the end of
        the file (default engine) or to the next occurrence
        (--legacy-ropchain), NAME's identity as a generic register slot is
        released. Produces no gadget and is never resolved via
        parser.Parser().get_op -- classify_ropchain special-cases a `free`
        step before _step_defn is ever called.
        '''
        if len(raw_args) != 1 or not raw_args[0]:
            raise FreeDirectiveError(
                'free(...) takes exactly one register-slot name, e.g. free(REG1)')
        return {'data': data, 'op': 'free', 'free': raw_args[0]}

    @staticmethod
    def _step_generic_operands(step: dict) -> list:
        ''' The raw operand tokens of a (non-free) step, whichever form it was
            parsed in -- positional `operands`, or the legacy op1/op2 keys. '''
        operands = step.get('operands')
        if operands is not None:
            return operands
        return [step.get('op1'), step.get('op2')]

    @staticmethod
    def _check_free_usage(steps: list[dict]) -> None:
        ''' Diagnostics only, for both engines: freeing a name that is neither a
            generic slot nor a concrete register, a name never used before this
            point, or a name already freed with no intervening use are all
            harmless no-ops in both assemblers, so this warns rather than errors
            (matching _strip_legacy_commas). A concrete register freed here is
            re-reservable by a later step (default engine only). '''
        ever_seen: set = set()
        pending_free: set = set()
        for step in steps:
            freed = step.get('free')
            if freed is not None:
                key = _canonical_slot_key(freed)
                if not _is_generic_slot(freed) and not _is_concrete_reg(freed):
                    debug.warning(f'free({freed}): only a generic register-slot name '
                                  f'(regN) or a concrete register can be freed; ignoring')
                elif key not in ever_seen:
                    debug.warning(f'free({freed}): {freed} was never used before this '
                                  f'point in the file; ignoring')
                elif key in pending_free:
                    debug.warning(f'free({freed}): {freed} was already freed with no '
                                  f'intervening use since; ignoring the repeated free')
                else:
                    pending_free.add(key)
                continue
            for v in RopChain._step_generic_operands(step):
                if _is_generic_slot(v) or _is_concrete_reg(v):
                    key = _canonical_slot_key(v)
                    ever_seen.add(key)
                    pending_free.discard(key)

    def _resolve_raw_gadgets(self, steps: list[dict], binaries, base,
                             badchars, badchar_bytes, arch, raw=False,
                             gadgets=None) -> None:
        ''' For every `raw(...)` step (the only producer of an inline `defn`),
            fill in defn.literal_gadgets -- the step-scoped candidates added to
            the pool in GadFinder._match_primitives -- when `binaries` is
            available. A step whose literal_gadgets were already resolved for the
            *same* scan parameters (e.g. `search` was called more than once with
            the same parsed steps and the same binaries) is not rescanned; a
            change in binaries/base/arch/bad-bytes rescans so no stale candidate
            from a previous invocation leaks through.

            Efficiency: when the already-scanned pool `gadgets` itself realizes
            the pattern (a terminator-ending gadget the normal scan emitted, the
            common case -- including abstract-register raw gadgets like
            `pop REG1 ; ret`), the direct whole-binary scan is pure redundancy,
            so it is skipped and the pool match in _match_primitives covers it.
            The scan (GadFinder.find_raw_gadgets) runs only for sequences the
            normal scan cannot produce: no ret/branch terminator (a bare
            `syscall`), or ones its filters drop (complex memory, segment
            override, non-deterministic branch). '''
        if not binaries:
            return
        # Everything find_raw_gadgets' result depends on, made hashable.
        key = (tuple(binaries),
               tuple(base) if isinstance(base, list) else base,
               arch, bool(raw),
               tuple(badchars) if badchars else None,
               tuple(badchar_bytes) if badchar_bytes else None)
        for step in steps:
            defn = step.get('defn')
            if defn is None:
                continue
            if defn.literal_gadgets is None or defn.literal_gadgets_key != key:
                if gadgets and self.gadfinder.match_operation(
                        gadgets, defn, [None, None]):
                    defn.literal_gadgets = []
                else:
                    defn.literal_gadgets = self.gadfinder.find_raw_gadgets(
                        binaries, defn, base=base, badchars=badchars,
                        badchar_bytes=badchar_bytes, arch=arch, raw=raw)
                defn.literal_gadgets_key = key

    def _rewrite_legacy_frees(self, steps: list[dict]) -> list[dict]:
        '''
        --legacy-ropchain approximation of `free`: rewrite the step list so
        that, from a free(NAME) line onward, NAME is a brand-new internal
        identity, decoupling it from its earlier occurrences in Tree's
        whole-file global intersection. Occurrences between two frees of the
        same NAME (or before the first / after the last) still share one
        identity, exactly like today's semantics without `free`. `free` steps
        are dropped here -- classify_ropchain/Tree never see them.
        '''
        epoch: dict = {}
        fresh_for_epoch: dict = {}
        counter = count()

        def resolve(value):
            if not _is_generic_slot(value):
                return value
            e = epoch.get(value, 0)
            if e == 0:
                return value
            key = (value, e)
            if key not in fresh_for_epoch:
                fresh_for_epoch[key] = f'REG{_LEGACY_FREE_SLOT_BASE + next(counter)}'
            return fresh_for_epoch[key]

        def rewrite(step):
            new_step = dict(step)
            if step.get('operands') is not None:
                new_step['operands'] = [resolve(v) if isinstance(v, str) else v
                                        for v in step['operands']]
            for k in ('op1', 'op2'):
                if isinstance(step.get(k), str):
                    new_step[k] = resolve(step[k])
            return new_step

        out = []
        for step in steps:
            freed = step.get('free')
            if freed is not None:
                if _is_generic_slot(freed):
                    epoch[freed] = epoch.get(freed, 0) + 1
                continue
            out.append(rewrite(step))
        return out

    def _parse_explicit_gadget_fields(self, line: str) -> tuple:
        '''
        Field parsing for `raw(...)`:

            raw([mnemonic, ...], [operands], [dst], [src])

        The four bracketed fields are the instruction mnemonics, their operands,
        and the concrete registers written (dst) / read (src) for the
        assembler's side-effect tracking.

        Operands map to instructions positionally: with no parenthesised groups
        every operand belongs to the *first* instruction (the common case:
        `pop rdi ; ret`, `mov [rdi], rax ; ret`); to give operands to several
        instructions, wrap each instruction's operands in `(...)`
        (`raw([pop, pop, ret], [(rdi), (rsi)], [rdi, rsi], [])`).

        Returns (instructions, name, dst, src).
        '''
        body = self._raw_body(line)
        fields = self._split_top_level(body)
        if len(fields) != 4:
            raise RawGadgetError('a raw gadget needs exactly four bracketed '
                                 'fields: [mnemonics], [operands], [dst], [src]')

        mnemonics = self._raw_list(fields[0], 'mnemonics')
        if not mnemonics:
            raise RawGadgetError('a raw gadget needs at least one mnemonic')
        per_instr_ops = self._raw_operands(fields[1], len(mnemonics))
        dst = self._raw_list(fields[2], 'dst')
        src = self._raw_list(fields[3], 'src')

        instructions = [{'mnemonic': m, 'operands': ops}
                        for m, ops in zip(mnemonics, per_instr_ops)]
        name = ' ; '.join(
            f"{ins['mnemonic']} {', '.join(ins['operands'])}".strip()
            for ins in instructions)

        return instructions, name, dst, src

    def _parse_raw_line(self, line: str) -> dict:
        '''
        Parse an explicit-gadget line into a chain step carrying its own inline
        OperationDef:

            raw([mnemonic, ...], [operands], [dst], [src])

        The step is otherwise identical to a ROPLang step, so the
        classifier/assembler consume it unchanged; the only difference is that
        its definition is built here instead of resolved from the operation
        catalog. The gadget is matched architecture specifically (no
        multi-architecture realizations).

        **Abstract registers.** An operand written as a generic slot (REGn, or
        a TMP_REG scratch, or an opN placeholder) makes the raw gadget a
        full-fledged, solver-aware gadget rather than a verbatim one: each
        distinct slot becomes a positional operand (op1, op2, ... in
        first-appearance order), renamed throughout the instruction pattern and
        the dst/src roles exactly like a catalog operation. The ordinary
        operation matcher (operation.match_gadgets) then binds and annotates it
        against the scanned gadgets, and the chain solver resolves and unifies
        the slot with the same name used elsewhere in the chain -- so
        `raw([pop, pop, ret], [(REG1), (REG2)], [REG1, REG2], [])` matches any
        `pop X ; pop Y ; ret` and lets the solver pick X/Y. A gadget with no
        abstract slot is matched exactly as written (operands=0), unchanged.

        A raw gadget carries no ret/branch terminator requirement: its
        candidates come from the scanned gadget pool and, for sequences the
        normal backward scan cannot produce (no ret/branch terminator, e.g. a
        bare `syscall`/`svc 0`/`ecall`, or ones its filters drop), from
        GadFinder.find_raw_gadgets' direct scan (see RopChain.search /
        _resolve_raw_gadgets). If you want a terminator, include it among the
        mnemonics (`pop rdi ; ret`).
        '''
        instructions, name, dst, src = self._parse_explicit_gadget_fields(line)

        slots = self._raw_abstract_slots(instructions)
        if not slots:
            # Verbatim gadget: no abstract registers, matched byte-for-byte.
            defn = OperationDef(name, operands=0, dst_roles=dst, src_roles=src)
            defn.add_realization([{'gadget': instructions}])
            return {'data': line.strip(), 'op': name, 'operands': [], 'defn': defn}

        # Abstract gadget: map each slot to a positional operand opN and rename
        # it in the instruction pattern and the dst/src roles, so the existing
        # operation matcher / chain solver treat it like any ROPLang operand.
        rename = {slot: f'op{i + 1}' for i, slot in enumerate(slots)}
        pattern = [{'mnemonic': ins['mnemonic'],
                    'operands': [self._rename_raw_operand(op, rename)
                                 for op in ins['operands']]}
                   for ins in instructions]
        dst_roles = [rename.get(r, r) for r in dst]
        src_roles = [rename.get(r, r) for r in src]
        defn = OperationDef(name, operands=len(slots),
                            dst_roles=dst_roles, src_roles=src_roles)
        defn.add_realization([{'gadget': pattern}])

        # The step's operand values are the original slot names, in op1, op2,
        # ... order, so bind_step binds opN -> REGn and the solver unifies REGn
        # with its uses elsewhere in the chain.
        return {'data': line.strip(), 'op': name,
                'operands': list(slots), 'defn': defn}

    @staticmethod
    def _raw_operand_reg(token: str) -> str:
        ''' The bare register token of a raw-gadget operand: the inner name of a
            memory operand ([rdi] -> rdi), otherwise the token itself. '''
        token = token.strip()
        if token.startswith('[') and token.endswith(']'):
            return token[1:-1].strip()
        return token

    @staticmethod
    def _raw_abstract_slots(instructions: list[dict]) -> list[str]:
        ''' The distinct abstract register slots (REGn / opN / TMP_REG) used in
            the instruction operands, in first-appearance order -- the operands
            the chain solver resolves for this gadget (op1, op2, ...
            positionally). Empty for a verbatim gadget. '''
        slots: list[str] = []
        for ins in instructions:
            for op in ins['operands']:
                reg = RopChain._raw_operand_reg(op)
                if is_abstract_name(reg) and reg not in slots:
                    slots.append(reg)
        return slots

    @staticmethod
    def _rename_raw_operand(token: str, rename: dict) -> str:
        ''' Rewrite an operand token's register to its positional opN slot,
            preserving a memory operand's brackets ([REG1] -> [op1]). A token
            with no abstract register (concrete reg or immediate) is unchanged. '''
        token = token.strip()
        if token.startswith('[') and token.endswith(']'):
            inner = token[1:-1].strip()
            return f'[{rename.get(inner, inner)}]'
        return rename.get(token, token)

    @staticmethod
    def _raw_body(line: str) -> str:
        ''' The text between the outermost parentheses of a `raw(...)` line,
            with any trailing `;` comment removed. '''
        line = RopChain._strip_line_comment(line).strip()
        open_paren = line.find('(')
        if open_paren == -1 or not line.endswith(')'):
            raise RawGadgetError('malformed raw gadget: expected raw(...)')
        return line[open_paren + 1:-1]

    @staticmethod
    def _strip_line_comment(line: str) -> str:
        ''' Drop a trailing `;` comment, ignoring any `;` nested inside brackets
            (a raw gadget's fields never contain `;`, but stay bracket-aware). '''
        depth = 0
        for i, ch in enumerate(line):
            if ch in '[(':
                depth += 1
            elif ch in ')]':
                depth = max(0, depth - 1)
            elif ch == ';' and depth == 0:
                return line[:i]
        return line

    @staticmethod
    def _split_top_level(s: str, sep: str = ',') -> list[str]:
        ''' Split `s` on `sep` at bracket depth 0, honouring `[]` and `()`
            nesting, and strip each part. '''
        parts, depth, cur = [], 0, ''
        for ch in s:
            if ch in '[(':
                depth += 1
            elif ch in ')]':
                depth -= 1
            if ch == sep and depth == 0:
                parts.append(cur.strip())
                cur = ''
            else:
                cur += ch
        parts.append(cur.strip())
        return parts

    @staticmethod
    def _unbracket(field: str, what: str) -> str:
        field = field.strip()
        if not (field.startswith('[') and field.endswith(']')):
            raise RawGadgetError(f'the {what} field must be wrapped in [ ]')
        return field[1:-1].strip()

    @staticmethod
    def _raw_list(field: str, what: str) -> list[str]:
        ''' A bracketed, comma-separated field ([a, b, c]) as a list of tokens,
            dropping empties (so `[]` is an empty list). '''
        inner = RopChain._unbracket(field, what)
        return [tok for tok in RopChain._split_top_level(inner) if tok]

    @staticmethod
    def _raw_operands(field: str, n_instr: int) -> list[list[str]]:
        '''
        Resolve the operands field into a per-instruction operand list (one entry
        per mnemonic). With no `(...)` groups all operands belong to the first
        instruction; with groups, each top-level element is one instruction's
        operands -- a `(...)` group its full operand list, a bare token a single
        operand -- assigned to instructions in order.
        '''
        inner = RopChain._unbracket(field, 'operands')
        elements = [e for e in RopChain._split_top_level(inner) if e]
        per_instr: list[list[str]] = [[] for _ in range(n_instr)]
        if not elements:
            return per_instr

        grouped = any(e.startswith('(') and e.endswith(')') for e in elements)
        if not grouped:
            per_instr[0] = elements
            return per_instr

        if len(elements) > n_instr:
            raise RawGadgetError(
                f'{len(elements)} operand groups for {n_instr} instruction(s)')
        for i, element in enumerate(elements):
            if element.startswith('(') and element.endswith(')'):
                ops = [o for o in RopChain._split_top_level(element[1:-1]) if o]
            else:
                ops = [element]
            per_instr[i] = ops
        return per_instr


class Tree:
    '''
    Resolves the concrete register assignments for the generic register slots
    (regN) shared across the (already expanded, 2-operand) chain steps. Works
    from the per-step classified gadgets the gadfinder produced; `gadfinder` is
    consulted only for the arch's abstract-register predicate.
    '''
    def __init__(self, steps, ops_gadgets, gadfinder):
        self.ropchain = steps
        self.ops_gadgets = ops_gadgets
        self.gadfinder = gadfinder

    def traverse(self):
        (state, op_pairs) = self._get_initial_state()
        combinations = self._traverse(state, op_pairs)
        debug.info(f'Exploring {len(combinations)} register combinations')
        return combinations

    def _get_initial_state(self):
        state: dict[str, list[str]] = {}
        op_pairs: list = []

        is_generic = _is_generic_slot

        for item, op_gadgets in zip(self.ropchain, self.ops_gadgets):
            op1_key, op2_key = item.get('op1'), item.get('op2')

            if is_generic(op1_key) and is_generic(op2_key):
                pairs = frozenset(
                    (g.slot_op1, g.slot_op2)
                    for g in op_gadgets
                    if g.slot_op1 and g.slot_op2
                    and self.gadfinder.is_abstract_reg(g.slot_op1)
                    and self.gadfinder.is_abstract_reg(g.slot_op2)
                )
                op_pairs.append((op1_key, op2_key, pairs))
                op1_vals = sorted({p[0] for p in pairs})
                op2_vals = sorted({p[1] for p in pairs})
            else:
                op_pairs.append(None)
                op1_vals = sorted({
                    g.slot_op1 for g in op_gadgets
                    if g.slot_op1 and self.gadfinder.is_abstract_reg(g.slot_op1)
                }) if is_generic(op1_key) else []

                op2_vals = sorted({
                    g.slot_op2 for g in op_gadgets
                    if g.slot_op2 and self.gadfinder.is_abstract_reg(g.slot_op2)
                }, key=str) if is_generic(op2_key) else []

            for key, vals in ((op1_key, op1_vals), (op2_key, op2_vals)):
                if key is None or not is_generic(key):
                    continue
                if key in state:
                    state[key] = [v for v in vals if v in state[key]]
                else:
                    state[key] = vals

        return (state, op_pairs)

    def _traverse(self, state: dict[str, list[str]], op_pairs: list) -> list[dict[str, str]]:
        '''
        Enumerate the register assignments for the abstract slots. Distinct
        slots MAY share a register: an operation can legitimately alias its
        operands (e.g. `sub op1, op2 ; adc op1, REGn` with op1 == op2). Validity
        is enforced by _check_pairs (only real gadget pairs) and, later, by the
        DFS side-effect tracking -- not by forcing every slot to differ.
        '''
        items = list(state.items())
        results: list[dict[str, str]] = []

        def backtrack(index: int, current: dict[str, str]) -> None:
            if index == len(items):
                results.append(current.copy())
                return

            key, possible_values = items[index]

            for val in possible_values:
                current[key] = val
                if self._check_pairs(current, op_pairs):
                    backtrack(index + 1, current)
                del current[key]

        backtrack(0, {})
        return results

    def _check_pairs(self, combo: dict[str, str], op_pairs: list) -> bool:
        for entry in op_pairs:
            if entry is None:
                continue
            op1_key, op2_key, pairs = entry
            op1_val = combo.get(op1_key)
            op2_val = combo.get(op2_key)
            if op1_val is not None and op2_val is not None:
                if (op1_val, op2_val) not in pairs:
                    return False
        return True


class RopChainNotFound(Exception):
    pass


class RawGadgetError(Exception):
    ''' A malformed explicit-gadget (`raw(...)`) line in a ROP-chain file. '''
    pass


class FreeDirectiveError(Exception):
    ''' A malformed `free(...)` directive in a ROP-chain file. '''
    pass
