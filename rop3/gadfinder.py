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

import os
import re
import bisect
import capstone
from itertools import product, count

from rop3.cache import GadgetCache
import rop3.utils as utils
import rop3.debug as debug
import rop3.binary
import rop3.search as search
from rop3.operation import OperationDef, match_gadgets, realize
from rop3.arch import arch_singleton
import rop3.parser as parser

from .gadget import Gadget

''' Flags when searching gadgets '''
DEFAULT = 0
KEEP_DUPLICATES = 1
JOP = 2
ROP = 4
RETF = 8
ALLOW_UNDETERMINISTIC = 16
ALLOW_COMPLEX_MEM = 32
AVOID_CANARY = 64
ALLOW_RET_IMM = 128
ALLOW_REG_ALIASES = 256
KEEP_CONTRADICTORY = 512
UNFRAMED = 1024
ROPBLOCK = 2048
ALLOW_SEGMENT_OVERRIDE = 4096

''' Terminator canary bytes to avoid in gadget addresses by default:
    0x00 (string terminator for strcpy() and alike), 0x0a and 0x0d (line
    terminators for gets() and alike) and 0xff (EOF). See issue #5. '''
CANARY_BYTES = (0x00, 0x0a, 0x0d, 0xff)

# Base for the fresh generic register slots that stand in for an operation's
# unbound operands (see GadFinder.bind_step). Kept far above any REGn a ROPLang
# definition uses so the two never collide.
_FRESH_SLOT_BASE = 9000000

# Base for the fresh generic slots the legacy engine renames a TMP_REG scratch
# temporary to, per operation instance (see GadFinder.classify_ropchain). Kept
# distinct from _FRESH_SLOT_BASE (9000000) and ropchain._LEGACY_FREE_SLOT_BASE
# (9500000) so the fresh-name spaces never collide within one run.
_TEMP_SLOT_BASE = 9900000

# A TMP_REG scratch temporary (TMP_REG, TMP_REG1, ...): an operation-local
# register the operation drops once it ends. Self-identifying by prefix, so it
# is never confused with a user-named REGn slot or an unbound-operand fill.
_TEMP_SLOT_RE = re.compile(r'^TMP_REG\d*$')


def _is_temp_slot(name) -> bool:
    ''' Whether `name` is a TMP_REG scratch temporary. '''
    return isinstance(name, str) and bool(_TEMP_SLOT_RE.match(name))


def normalize_bases(filenames, base) -> list:
    ''' One base address per binary. A scalar (or None), or a length-1 list, is
        replicated across all binaries; any other list must already have exactly
        one entry per binary. The CLI argument parser pre-expands a single --base,
        but the public API passes `base` straight through, so without this a short
        list would be silently truncated by `zip`, dropping input binaries (and a
        long list would drop bases). Rejecting the mismatch keeps every entry
        point consistent. '''
    n = len(filenames)
    if not isinstance(base, list):
        return [base] * n
    if len(base) == 1:
        return base * n
    if len(base) != n:
        raise rop3.binary.BinaryException(
            f'number of base addresses ({len(base)}) does not match '
            f'number of binaries ({n})')
    return list(base)


class GadFinder:
    '''
    Class to search gadgets in a binary
    '''
    def __init__(self, depth=None, flags=DEFAULT, cache=False, cache_dir=None,
                 jobs=1):
        self.depth = depth
        self.flags = flags
        self._cache = GadgetCache(cache_dir) if cache else None
        self._jobs = max(1, int(jobs)) if jobs else 1
        # Memoized arch._rop_terminations(include_retf=True) for the ropblock
        # body filter (constant per arch; see _ropblock_body_ok).
        self._rop_terms_cache = None
        self._rop_terms_arch = None

    def find(self, filenames: list[str], base=None, badchars=None,
             badchar_bytes=None, arch=None, symbols=False, raw=False) -> list[Gadget]:
        ''' base is normalized to one entry per binary (replicating a single
            value and rejecting other length mismatches) so no input binary is
            silently dropped by zip -- the CLI pre-expands, the API may not. '''
        bases = normalize_bases(filenames, base)
        avoid = self._avoid_bytes(badchars)

        if not self._keep_duplicates():
            seen: dict = {}
            for filename, file_base in zip(filenames, bases):
                binary = self._open_binary(filename, file_base, arch, raw)
                symtab = self._symbol_table(binary) if symbols else None
                before = len(seen)
                total = 0
                for gadget in self._search_gadgets(binary, badchars, badchar_bytes, symtab):
                    total += 1
                    existing = seen.get(gadget)
                    if existing is None:
                        gadget.count = 1
                        seen[gadget] = gadget
                    else:
                        existing.count += 1
                        ''' Among duplicates, keep the address with the fewest
                            terminator canary bytes; break ties by the lower
                            address so the result is deterministic regardless
                            of scan order (serial or parallel). See issue #5. '''
                        if self._avoid_canary():
                            new_key = (self._addr_canary_score(gadget, avoid), gadget.vaddr)
                            cur_key = (self._addr_canary_score(existing, avoid), existing.vaddr)
                            if new_key < cur_key:
                                gadget.count = existing.count
                                seen[gadget] = gadget
                unique = len(seen) - before
                debug.info(f'{unique} unique gadgets ({total - unique} duplicates discarded)')
            return self._sort_gadgets(list(seen.values()))
        else:
            gadgets = []
            for filename, file_base in zip(filenames, bases):
                binary = self._open_binary(filename, file_base, arch, raw)
                symtab = self._symbol_table(binary) if symbols else None
                gadgets.extend(self._search_gadgets(binary, badchars, badchar_bytes, symtab))
            return self._sort_gadgets(gadgets)

    def _avoid_bytes(self, badchars) -> set:
        ''' Bytes to avoid in gadget addresses when deduplicating: the
            user-supplied bad chars if any, else the default canary bytes. '''
        if badchars:
            return {int(badchar, 0) for badchar in badchars}
        return set(CANARY_BYTES)

    def _addr_canary_score(self, gadget: Gadget, avoid: set) -> int:
        ''' Number of bytes to avoid present in the gadget's packed address '''
        packed = utils.pack_addr(gadget.vaddr, arch_singleton.arch.address_size)
        return sum(byte in avoid for byte in packed)

    def _sort_gadgets(self, gadgets: list[Gadget]) -> list[Gadget]:
        return sorted(gadgets, key=lambda g: (os.path.basename(g.filename), g.vaddr))

    def _open_binary(self, filename, base, arch=None, raw=False):
        binary = rop3.binary.Binary(filename, base, arch, raw)
        binary_arch = binary.get_arch()
        if arch_singleton.is_initialized() and not arch_singleton.matches(binary_arch):
            debug.error(f'{filename}: mixing architectures (x86/x64) in a single run is not supported')
        arch_singleton.initialize(binary_arch)
        arch_singleton.allow_reg_aliases = self._allow_reg_aliases()
        return binary

    def _symbol_table(self, binary):
        ''' Sorted (address, name) pairs and a parallel address list for the
            nearest-symbol bisect (see _nearest_symbol). '''
        symbols = sorted(binary.get_symbols())
        addrs = [addr for addr, _ in symbols]
        return (addrs, symbols)

    def _nearest_symbol(self, vaddr, symbol_table):
        ''' Name (with byte offset) of the closest symbol at or below vaddr. '''
        addrs, symbols = symbol_table
        idx = bisect.bisect_right(addrs, vaddr) - 1
        if idx < 0:
            return None
        sym_addr, name = symbols[idx]
        offset = vaddr - sym_addr
        return f'{name}+{hex(offset)}' if offset else name

    def find_op(self, filenames, op, operands=None, base=None,
                badchars=None, badchar_bytes=None, arch=None, symbols=False):
        gadgets = self.find(filenames, base, badchars, badchar_bytes, arch, symbols)
        return self.find_op_from_gadgets(gadgets, op, operands)

    def find_op_from_gadgets(self, gadgets, op, operands=None):
        from rop3.ropchain import RopChain, RopChainNotFound

        resolved = parser.Parser().get_op(op)

        operands = list(operands) if operands else []
        step = {'op': op, 'operands': operands,
                'data': f'{op}({", ".join(operands)})'}

        # Operations realized as multi-step chains (containing operation refs or
        # more than one gadget) expand into ROP chains. The chain path resolves
        # operand tokens itself (via _resolve_operand in _match_primitives), so
        # pass them through raw there.
        has_chain = any(not real.is_single_gadget for real in resolved.realizations)
        if has_chain:
            try:
                return list(RopChain(self).search(gadgets, [step], prune_equivalent=False))
            except RopChainNotFound:
                return []

        # Primitive branch: apply the same operand normalization the chain path
        # does -- the REG_SP/REG_BP aliases and the generic-slot/TMP_REG ->
        # "any register" mapping -- so `--op`/`--operands` behaves like a
        # single-step .ropchain file instead of treating `REG_SP`/`reg1` as
        # unmatchable concrete register names.
        resolved_operands = [self._resolve_operand(o) for o in operands]
        return self.match_operation(gadgets, resolved, resolved_operands,
                                    reject_clobbered=not self._keep_contradictory())

    # --- ROP-chain classification -----------------------------------------

    def classify_ropchain(self, gadgets, steps, legacy=False):
        '''
        Resolve a parsed ROP-chain request into the gadgets that realize it.

        `steps` is the parsed request: a list of {'op', 'operands', 'data'}
        dicts, or a `free(NAME)` directive step ({'op': 'free', 'free': NAME},
        see RopChain._parse_free_line). Each real step is bound and expanded
        into its alternative primitive chains (a compound operation has
        several); a free step contributes no primitive and is never resolved
        via _step_defn/bind_step/expand_operation. The cartesian product
        across steps' alternatives enumerates the candidate realizations, and
        every 2-operand primitive of a realization is matched against
        `gadgets`.

        A TMP_REG scratch temporary is an operation-local register dropped once
        the operation ends. Under the default engine it is dropped via the
        `free` mechanism: an auto-free event is emitted at the operation's
        boundary (right after its last primitive), exactly like an explicit
        free(NAME). The legacy Tree engine ignores free_events, so `legacy`
        instead renames each operation instance's TMP_REG to a fresh unique
        generic slot -- the same parse-time-rename approximation
        RopChain._rewrite_legacy_frees uses for explicit free -- so Tree treats
        each operation's temporary independently.

        Returns a list of (realization, free_events) pairs: `realization` is
        a list of (primitive_step, gadgets) pairs -- the per-step classified
        gadgets the assembler consumes; `free_events` is a list of
        (boundary_index, name) pairs, `boundary_index` the count of real
        primitives already emitted, within this realization, when a free(name)
        step was reached or an operation with a TMP_REG scratch ended (position
        is combo-dependent, since compound-operation alternatives have different
        primitive counts). Realizations in which some primitive matches no
        gadget are dropped.
        '''
        fresh = count()        # fresh generic slots for unbound operands
        temp_fresh = count()   # fresh generic slots for legacy TMP_REG renames
        # Per step, a list of alternatives; a real step's alternative is a
        # (chain, temp_names) pair, temp_names the TMP_REG scratch it drops at
        # its boundary (empty under legacy, which renames them away instead).
        per_step_alternatives = []
        free_names = []   # parallel to per_step_alternatives; None for a real step
        for step in steps:
            if step.get('free') is not None:
                per_step_alternatives.append([([], ())])   # no primitives, no temps
                free_names.append(step['free'])
                continue
            defn = self._step_defn(step)
            binding = self.bind_step(step, fresh, defn=defn)
            alternatives = self.expand_operation(defn, binding)
            if not alternatives:
                from rop3.ropchain import RopChainNotFound
                raise RopChainNotFound(
                    f'{step.get("data", step["op"])}: no realization for operation')
            # Carry an `lc` step's payload-only constant (its optional second
            # operand) onto the realized lc primitive(s) so the payload builder
            # can fill the loaded register's stack slot. lc is primitive, so each
            # alternative is a single lc primitive (incl. RISC-V's several load
            # forms); matching is unaffected (the constant is never an operand).
            if step.get('payload_const') is not None and step.get('op') == 'lc':
                for chain in alternatives:
                    for prim in chain:
                        if prim.get('op') == 'lc':
                            prim['payload_const'] = step['payload_const']
            per_step_alternatives.append(
                [self._prepare_temp_slots(chain, legacy, temp_fresh)
                 for chain in alternatives])
            free_names.append(None)

        realizations = []
        for combo in product(*per_step_alternatives):
            primitives = []
            free_events = []
            for name, (chain, temp_names) in zip(free_names, combo):
                if name is not None:               # explicit free(NAME) step
                    free_events.append((len(primitives), name))
                    continue
                primitives.extend(chain)
                for temp in temp_names:            # auto-drop this op's scratch
                    free_events.append((len(primitives), temp))
            bundle = self._match_primitives(gadgets, primitives)
            if bundle is not None:
                realizations.append((bundle, free_events))
        return realizations

    def _prepare_temp_slots(self, chain, legacy, temp_fresh):
        ''' Turn an expanded primitive chain into a (chain, temp_names) pair.

            The default engine keeps the literal TMP_REG names and returns them
            as `temp_names` so classify_ropchain can emit an auto-free at the
            operation's boundary. The legacy engine (which cannot free
            positionally) instead renames each distinct TMP_REG in this chain to
            a fresh unique generic slot drawn from `temp_fresh`, so Tree treats
            the operation's temporary independently, and returns no temp_names
            (there is nothing to free). '''
        temps = []
        for prim in chain:
            for val in (prim.get('op1'), prim.get('op2')):
                if _is_temp_slot(val) and val not in temps:
                    temps.append(val)
        if not temps:
            return (chain, ())
        if not legacy:
            return (chain, tuple(temps))
        rename = {t: f'REG{_TEMP_SLOT_BASE + next(temp_fresh)}' for t in temps}
        renamed = []
        for prim in chain:
            prim = dict(prim)
            for key in ('op1', 'op2'):
                if prim.get(key) in rename:
                    prim[key] = rename[prim[key]]
            renamed.append(prim)
        return (renamed, ())

    def _match_primitives(self, gadgets, primitives):
        ''' Match each primitive step against `gadgets`, returning a list of
            (step, gadgets) pairs. None if any primitive matches no gadget (the
            realization is infeasible and is skipped).

            A `raw(...)` primitive (RopChain._parse_raw_line) may carry its
            own `literal_gadgets` -- candidates found by find_raw_gadgets's
            direct scan, independent of the normal backward gadget scan. Those
            are added to the pool for *this primitive only*, never merged into
            `gadgets` itself: a raw gadget with no terminator does not return
            control anywhere, so leaking one into the shared pool could let an
            unrelated step pick it and silently produce a broken chain. '''
        bundle = []
        for prim in primitives:
            operands = [self._resolve_operand(prim.get('op1')),
                        self._resolve_operand(prim.get('op2'))]
            defn = prim['defn']
            pool = gadgets
            if defn.literal_gadgets:
                pool = gadgets + defn.literal_gadgets
            gads = self.match_operation(pool, defn, operands)
            if not gads:
                debug.info(f'{prim["data"]}: no matching gadgets')
                return None
            debug.info(f'{prim["data"]}: {len(gads)} matching gadgets')
            bundle.append((prim, gads))
        return bundle

    def _resolve_operand(self, val):
        ''' Map a primitive operand to a match value: REG_SP/REG_BP -> the arch
            pointer register, a generic REGn slot or a TMP_REG scratch temporary
            -> None (matches any register), anything else -> itself. '''
        if val is None:
            return None
        aliased = self.resolve_reg_alias(val)   # REG_SP/REG_BP -> sp/bp
        if aliased != val:
            return aliased
        if isinstance(val, str) and (val.lower().startswith('reg')
                                     or val.upper().startswith('TMP_REG')):
            return None
        return val

    def match_operation(self, gadgets: list[Gadget], defn: OperationDef,
                        operands, reject_clobbered: bool = True) -> list[Gadget]:
        ''' Gadgets realizing operation definition `defn` with the given
            positional operands. The single entry point for operation matching;
            the ROPLang name is resolved to `defn` here in gadfinder (via the
            parser), keeping the matcher free of name lookups. '''
        return match_gadgets(defn, operands, gadgets, reject_clobbered=reject_clobbered)

    def _step_defn(self, step):
        ''' The OperationDef backing a chain step. A step may carry its own
            `defn` (an explicit gadget defined inline in the ROP-chain file, see
            RopChain._parse_raw_line); otherwise the ROPLang name is resolved
            against the operation catalog. '''
        defn = step.get('defn')
        if defn is not None:
            return defn
        return parser.Parser().get_op(step['op'])

    def bind_step(self, step, fresh, defn=None):
        '''
        Resolve a requested chain step's operands to values, so a compound
        operation can be searched as a single operation with unbound (None)
        operands. Operands the user gave (positionally: an `operands` list or the
        op1/op2 keys) become concrete registers; any unbound operand becomes a
        fresh generic register slot drawn from `fresh` (a shared counter). So the
        expanded steps -- and thus ropchain construction -- only ever contain
        concrete registers and generic (REGn) slots, never the operation's opN
        names, regardless of how many operands it has.

        Raises parser.ParserException if the operation is undefined.
        '''
        if defn is None:
            defn = self._step_defn(step)
        operands = step.get('operands')
        if operands is None:
            operands = [step.get('op1'), step.get('op2')]
        binding = {}
        for i in range(defn.operands):
            value = operands[i] if i < len(operands) else None
            if value is None:
                value = f'REG{_FRESH_SLOT_BASE + next(fresh)}'
            binding[f'op{i + 1}'] = value
        return binding

    def expand_operation(self, defn, binding: dict) -> list[list[dict]]:
        ''' Flatten a ROPLang operation definition into its alternative
            2-operand primitive step chains. `defn` is the resolved
            OperationDef (from the catalog or an explicit inline gadget); any
            operation referenced during realization but undefined surfaces as
            RopChainNotFound, the assembler's own error type. '''
        from rop3.ropchain import RopChainNotFound
        try:
            return realize(defn, binding)
        except parser.ParserException as exc:
            raise RopChainNotFound(str(exc))

    def is_abstract_reg(self, reg):
        ''' Whether `reg` may be chosen as an abstract placeholder when crafting
            a chain (a canonical-width register for the scanned architecture).
            The stack pointer is excluded here -- it drives the chain's control
            flow, so binding a placeholder to it would let the solver clobber
            the chain itself. It stays matchable in gadget search, where
            is_valid_abstract_reg does not exclude it. '''
        arch = arch_singleton.arch
        return arch.is_valid_abstract_reg(reg) and not arch.is_stack_pointer(reg)

    def resolve_reg_alias(self, name):
        ''' Map the ROPLang stack/base-pointer aliases (REG_SP/REG_BP) to the
            architecture's concrete pointer registers; any other name passes
            through unchanged. '''
        arch = arch_singleton.arch
        return {'REG_SP': arch.sp, 'REG_BP': arch.bp}.get(name, name)

    def _search_gadgets(self, binary, badchars, badchar_bytes=None, symbol_table=None):
        '''
        Yield the gadgets of a binary, building them either from the on-disk
        cache (when enabled and warm) or from a fresh scan. The cache only
        stores the raw (vaddr, bytes) records; everything address/disassembly
        derived (decodes, symbol) is rebuilt here.
        '''
        # `depth is None` means "architecture default"; the arch is initialized
        # by the time any binary is scanned, so resolve it here.
        if self.depth is None:
            self.depth = arch_singleton.arch.default_depth

        key = None
        if self._cache is not None:
            key = self._cache.key(
                self._cache.file_hash(binary.raw_data),
                self._record_params(binary, badchars, badchar_bytes))
            cached = self._cache.load(key)
            if cached is not None:
                debug.info(f'{os.path.basename(binary.filename)}: '
                           f'{len(cached)} gadgets from cache')
                yield from self._reconstruct(binary, cached, symbol_table)
                return

        ''' The parallel scanner chunks by termination byte-offset, which only
            the Galileo backward walk supports; other strategies (the linear
            sweep, the abstract-gadget backward search) run single-threaded. The
            scanning itself lives in rop3.search; the finder only decides whether
            to use it and rebuilds gadgets from the raw records it returns. '''
        parallelizable = arch_singleton.arch.parallelizable and not self.ropblock
        if self._jobs > 1 and parallelizable:
            arch_obj = arch_singleton.arch
            sections = [(s['opcodes'], s['vaddr'])
                        for s in binary.get_exec_sections()]
            records = search.scan_parallel(
                sections, arch_obj.arch, arch_obj.mode, self.depth, self.flags,
                self._gad_terminations(), badchars, badchar_bytes, self._jobs)
            if self._cache is not None:
                self._cache.store(key, records)
            yield from self._reconstruct(binary, records, symbol_table)
            return

        if self._jobs > 1 and not parallelizable:
            name = arch_singleton.arch.scan_name(
                ropblock=self.ropblock, framed=self.framed)
            debug.info(f'{name} scan runs single-threaded; --jobs ignored')

        records = [] if self._cache is not None else None
        arch = arch_singleton.arch.arch
        mode = arch_singleton.arch.mode
        for vaddr, raw, decodes, frame in self._scan_sections(binary, badchars, badchar_bytes):
            # Every scan attaches its own frame mask inline, so use the one it
            # yields -- and cache it, so a reconstructed gadget carries exactly
            # the mask the scan produced (no re-derivation).
            if records is not None:
                records.append([vaddr, raw.hex(),
                                [bool(f) for f in frame] if frame is not None else None])
            symbol = self._nearest_symbol(vaddr, symbol_table) if symbol_table else None
            yield Gadget(filename=binary.filename, arch=arch, mode=mode,
                         vaddr=vaddr, decodes=decodes, bytes=raw, symbol=symbol,
                         frame=frame)

        if records is not None:
            self._cache.store(key, records)

    def find_raw_gadgets(self, filenames: list[str], defn: OperationDef,
                         base=None, badchars=None, badchar_bytes=None,
                         arch=None, raw=False) -> list[Gadget]:
        '''
        Direct scan for `defn`'s verbatim instruction pattern (a `raw(...)`
        chain step's single realization) -- used because the normal backward
        gadget scan (`find`/`_search_gadgets`) structurally only ever emits
        candidates whose last instruction is a valid ROP/JOP terminator
        (`Architecture.is_valid_rop_gadget`/`is_valid_jop_gadget`), so a raw
        gadget with no ret/branch terminator (e.g. a bare `syscall`/`svc 0`/
        `ecall`) is never even considered a candidate. This bypasses that
        machinery entirely: it just looks for the group of instructions.

        Fast path -- **assemble, then byte-regex the binary, take the first
        appearance**. `search.assemble` (Keystone) turns the pattern into the
        exact byte needle; `search.raw_byte_scan` locates it directly in each
        section's bytes (respecting alignment: every offset on x86 so an
        "unintended" mid-instruction match is still found, aligned offsets only
        on fixed-width ISAs). This avoids disassembling the whole binary, which
        is what made the plain forward scan too slow for large targets. Only the
        **first appearance** per binary is returned -- a raw gadget's copies are
        interchangeable (same instructions, same side effects), so one is enough.

        Fallback -- the Capstone forward scan: `search.literal_scan` (x86, every
        byte offset) or `search.aligned_literal_scan` (fixed-width, one linear
        pass), same first-appearance semantics. It runs when the fast path is
        unavailable (Keystone missing or its native library won't load, no
        Keystone backend for the arch such as RISC-V, or the text does not
        assemble -- `search.assemble` returns None) *and* when the assembled
        needle simply does not appear: the binary may encode the same
        instruction differently (e.g. `add rax, rbx` as 48 03 c3 rather than
        Keystone's 48 01 d8), which only the disassembly-based scan can match.
        So the fast path is strictly an optimization and never turns a real hit
        into a miss.

        Returns synthetic Gadgets with `frame = (False,) * pattern_len` --
        deliberately not a mask that marks the last position as framing, since
        that would make a single-instruction pattern permanently unmatchable
        (Set.iter_matches never anchors on a framing instruction, and for a
        1-instruction pattern the anchor and the last position are the same).

        **Abstract vs verbatim.** A verbatim pattern (no abstract operand,
        `defn.operands == 0`) returns only the **first appearance** per binary:
        its copies are interchangeable, and stopping at the first keeps the
        fast byte-regex path fast. An abstract pattern (operand placeholders
        opN, `defn.operands > 0`) never assembles -- so only the Capstone scan
        applies -- and its concrete register realizations are *not*
        interchangeable (`pop rax` and `pop rbx` are different gadgets the
        solver must choose among), so every **distinct** realization is kept
        (deduplicated by decoded instruction text, first address per signature).

        Out of scope for now: the on-disk gadget cache and `--jobs`
        parallelism -- this only runs when a chain file actually contains a
        `raw(...)` step.
        '''
        pattern = defn.realizations[0].links[0]
        pattern_len = len(pattern.items)
        asm_text = '\n'.join(str(item) for item in pattern.items)
        bases = normalize_bases(filenames, base)
        # An abstract pattern cannot assemble (operand placeholders) and its
        # register realizations are distinct gadgets; a verbatim one keeps the
        # first-appearance fast path.
        abstract = defn.operands > 0

        ret: list[Gadget] = []
        for filename, file_base in zip(filenames, bases):
            binary = self._open_binary(filename, file_base, arch, raw)
            arch_obj = arch_singleton.arch
            md = capstone.Cs(arch_obj.arch, arch_obj.mode)
            md.detail = True

            def accept_candidate(vaddr, cand_bytes):
                return (self._is_valid_address(vaddr, badchars, arch_obj.address_size)
                        and self._is_valid_bytes(cand_bytes, badchar_bytes))

            needle = None if abstract else search.assemble(asm_text, arch_obj)

            def fast_candidates(opcodes, vaddr):
                return search.raw_byte_scan(
                    opcodes, vaddr, needle, arch_obj.alignment, md.disasm,
                    accept_candidate=accept_candidate)

            def slow_candidates(opcodes, vaddr):
                scan = (search.literal_scan if arch_obj.alignment == 1
                        or getattr(arch_obj, 'compressed', False)
                        else search.aligned_literal_scan)
                return scan(opcodes, vaddr, arch_obj.alignment, md.disasm,
                            pattern_len, accept_candidate=accept_candidate)

            def make_gadget(vaddr, decodes, cand_bytes):
                return Gadget(
                    filename=binary.filename, arch=arch_obj.arch,
                    mode=arch_obj.mode, vaddr=vaddr, decodes=decodes,
                    bytes=cand_bytes, frame=(False,) * pattern_len)

            def collect(candidates, distinct):
                ''' Matching candidates from the section scan. Verbatim
                    (`distinct` False): the first appearance only. Abstract
                    (`distinct` True): every distinct instruction realization,
                    first address per (mnemonic, operands) signature. '''
                out: list[Gadget] = []
                seen: set = set()
                for section in binary.get_exec_sections():
                    opcodes, vaddr = section['opcodes'], section['vaddr']
                    for cand_vaddr, cand_bytes, decodes in candidates(opcodes, vaddr):
                        if pattern.matches_exactly(decodes) is None:
                            continue
                        if not distinct:
                            return [make_gadget(cand_vaddr, decodes, cand_bytes)]
                        sig = tuple((d.mnemonic, d.op_str) for d in decodes)
                        if sig in seen:
                            continue
                        seen.add(sig)
                        out.append(make_gadget(cand_vaddr, decodes, cand_bytes))
                return out

            if abstract:
                # No assembled needle exists; enumerate distinct realizations
                # directly with the Capstone scan.
                ret.extend(collect(slow_candidates, distinct=True))
                continue

            # Verbatim: fast byte-regex path first; fall back to the Capstone
            # scan not only when Keystone could not assemble (needle is None)
            # but also when the assembled needle is simply absent -- the binary
            # may hold an equivalent-but-different encoding of the same
            # instruction (e.g. `add rax, rbx` as 48 03 c3 vs Keystone's
            # 48 01 d8), which only the disassembly-based scan can match. So the
            # fast path never turns a real hit into a miss.
            found = collect(fast_candidates, distinct=False) if needle is not None else []
            if not found:
                found = collect(slow_candidates, distinct=False)
            ret.extend(found)
        return ret

    def _scan_sections(self, binary, badchars, badchar_bytes):
        ''' Single pass over the executable sections, delegating to the
            architecture's own gadget scan (Architecture.scan); yields the raw
            (vaddr, bytes, decodes) of every valid gadget. Each architecture
            wires the search strategy that fits its ISA, so there is no
            per-strategy branching here. '''
        arch_obj = arch_singleton.arch
        # Byte-pattern terminations drive the Galileo backward walk; the linear
        # sweeps find terminations by disassembly and ignore them.
        terminations = self._gad_terminations()

        md = capstone.Cs(arch_obj.arch, arch_obj.mode)
        md.detail = True

        def accept_candidate(vaddr, raw):
            return (self._is_valid_address(vaddr, badchars, arch_obj.address_size)
                    and self._is_valid_bytes(raw, badchar_bytes))

        for section in binary.get_exec_sections():
            opcodes, vaddr = section['opcodes'], section['vaddr']
            yield from arch_obj.scan(
                opcodes, vaddr, self.depth, md.disasm, self._is_valid_gadget,
                terminations=terminations, accept_candidate=accept_candidate,
                framed=self.framed, ropblock=self.ropblock,
                accept_decodes=self._ropblock_body_ok if self.ropblock else None)

    def _ropblock_body_ok(self, decodes) -> bool:
        ''' The supplementary gadget filters the ordinary scans apply via
            is_valid_rop/jop_gadget but the abstract-gadget (ropblock) search's
            own terminator/frame logic does not: the first-instruction
            complex-memory and segment-override filters (unless explicitly
            allowed), the intermediate conditional-branch rejection (unless
            --allow-undeterministic), and the far-return / return-immediate
            gating (--retf / --ret-imm). Keeps --ropblock consistent with the
            plain scan for the same options. '''
        if not decodes:
            return False
        arch = arch_singleton.arch
        if not self._allow_complex_mem() and arch.first_insn_has_complex_mem(decodes):
            return False
        if not self._allow_segment_override() and arch.first_insn_has_segment_override(decodes):
            return False
        if not self._allow_undeterministic() and any(
                arch.base_mnemonic(ins.mnemonic) in arch.conditional_branch_mnemonics
                for ins in decodes[:-1]):
            return False
        # `_rop_terminations` is a constant for the run; building it per
        # candidate is pure waste in the hot ropblock body filter. Memoize it
        # (keyed by the arch instance, which is fixed per process).
        rop_terms = self._rop_terms_cache
        if rop_terms is None or self._rop_terms_arch is not arch:
            rop_terms = arch._rop_terminations(include_retf=True)
            self._rop_terms_cache = rop_terms
            self._rop_terms_arch = arch
        term_mnem = arch.base_mnemonic(decodes[-1].mnemonic)
        if term_mnem == 'retf' and not self._retf():
            return False
        if not self._allow_ret_imm() and arch._has_ret_imm(decodes, rop_terms):
            return False
        return True

    def _reconstruct(self, binary, records, symbol_table):
        ''' Rebuild Gadget objects from cached (vaddr, hex-bytes, frame) records.
            The frame mask is the one the scan produced (cached alongside the
            bytes), so a reconstructed gadget matches a freshly scanned one. '''
        arch = arch_singleton.arch.arch
        mode = arch_singleton.arch.mode
        md = capstone.Cs(arch, mode)
        md.detail = True
        for record in records:
            vaddr, hexbytes = record[0], record[1]
            raw = bytes.fromhex(hexbytes)
            decodes = list(md.disasm(raw, vaddr))
            frame = tuple(record[2]) if len(record) > 2 and record[2] is not None else None
            symbol = self._nearest_symbol(vaddr, symbol_table) if symbol_table else None
            yield Gadget(filename=binary.filename, arch=arch, mode=mode,
                         vaddr=vaddr, decodes=decodes, bytes=raw, symbol=symbol,
                         frame=frame)

    def _record_params(self, binary, badchars, badchar_bytes) -> dict:
        ''' Everything (besides file content) that changes the raw record set,
            so a different option misses the cache cleanly. '''
        arch = arch_singleton.arch
        return {
            # Record layout version: bumped when the cached record shape changes
            # (now [vaddr, hex, frame] for every gadget) so older caches miss.
            'record_version': 2,
            'depth': self.depth,
            'flags': int(self.flags),
            'arch': [arch.arch, arch.mode],
            'badchars': sorted(badchars) if badchars else None,
            'badchar_bytes': sorted(badchar_bytes) if badchar_bytes else None,
            'sections': [[s['vaddr'], len(s['opcodes'])]
                         for s in binary.get_exec_sections()],
        }

    def _gad_terminations(self):
        ret = []

        arch = arch_singleton.arch

        ret_imm = self._allow_ret_imm()
        if self._rop():
            ret.extend(arch.get_rop_terminations(include_ret_imm=ret_imm))
        if self._retf():
            ret.extend(arch.get_rop_terminations(include_retf=True, include_ret_imm=ret_imm))
        if self._jop():
            ret.extend(arch.get_jop_terminations())

        return ret

    def _rop(self) -> bool:
        return bool(self.flags & ROP)

    def _jop(self) -> bool:
        return bool(self.flags & JOP)

    def _retf(self) -> bool:
        return bool(self.flags & RETF)

    def _allow_undeterministic(self) -> bool:
        return bool(self.flags & ALLOW_UNDETERMINISTIC)

    def _allow_complex_mem(self) -> bool:
        return bool(self.flags & ALLOW_COMPLEX_MEM)

    def _allow_segment_override(self) -> bool:
        return bool(self.flags & ALLOW_SEGMENT_OVERRIDE)

    def _keep_duplicates(self) -> bool:
        return bool(self.flags & KEEP_DUPLICATES)

    def _avoid_canary(self) -> bool:
        return bool(self.flags & AVOID_CANARY)

    def _allow_ret_imm(self) -> bool:
        return bool(self.flags & ALLOW_RET_IMM)

    def _allow_reg_aliases(self) -> bool:
        return bool(self.flags & ALLOW_REG_ALIASES)

    def _keep_contradictory(self) -> bool:
        return bool(self.flags & KEEP_CONTRADICTORY)

    @property
    def framed(self) -> bool:
        ''' Whether the framed search is enabled. It is the default; the
            UNFRAMED flag disables it. '''
        return not (self.flags & UNFRAMED)

    @property
    def ropblock(self) -> bool:
        ''' Whether the abstract-gadget (ropblock) search is enabled: back a
            terminator with a stack-loaded branch register (see
            search.backwards_framed_search). '''
        return bool(self.flags & ROPBLOCK)

    def _is_valid_gadget(self, decodes):
        ''' Invalid instructions and, thus, not decoded '''
        if not decodes:
            return False

        ret = False
        arch = arch_singleton.arch
        allow_undeterministic = self._allow_undeterministic()
        allow_ret_imm = self._allow_ret_imm()
        if self._rop():
            ret |= arch.is_valid_rop_gadget(decodes, allow_undeterministic=allow_undeterministic, allow_ret_imm=allow_ret_imm)
        if self._retf():
            ret |= arch.is_valid_rop_gadget(decodes, include_retf=True, allow_undeterministic=allow_undeterministic, allow_ret_imm=allow_ret_imm)
        if not ret and self._jop():
            ret |= arch.is_valid_jop_gadget(decodes, allow_undeterministic=allow_undeterministic)

        if ret and not self._allow_complex_mem():
            if arch.first_insn_has_complex_mem(decodes):
                return False
        if ret and not self._allow_segment_override():
            if arch.first_insn_has_segment_override(decodes):
                return False

        return ret

    def _is_valid_address(self, vaddr, badchars, address_size):
        if not badchars:
            return True

        vaddr = utils.pack_addr(vaddr, address_size)

        return not any([bytes([int(badchar, 0)]) in vaddr for badchar in badchars])

    def _is_valid_bytes(self, gadget_bytes, badchar_bytes):
        ''' Reject gadgets whose opcode bytes contain a forbidden byte. See
            issue #21. '''
        if not badchar_bytes:
            return True

        forbidden = {int(b, 0) for b in badchar_bytes}
        return not any(byte in forbidden for byte in gadget_bytes)

