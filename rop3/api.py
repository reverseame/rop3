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

import rop3.gadfinder as gadfinder
from rop3.gadfinder import GadFinder
from rop3.ropchain import RopChain
from rop3.binary import Binary


class Rop3:
    '''
    High-level, reusable entry point to rop3.

    Example:
        from rop3 import Rop3
        r = Rop3("libc.so.6", base="0x7f0000000000")
        r.gadgets()                       # list[Gadget]
        r.find_op("mov", ["rdi", "rax"])
        r.ropchain("chain.txt")

    The discovered gadgets are scanned once and cached on the instance, so
    repeated queries (and the interactive mode) do not re-scan the binary.
    '''

    def __init__(self, binaries, *, depth=None, rop=True, jop=False,
                 retf=False, all=False, allow_undeterministic=False,
                 allow_complex_mem=False, avoid_canary=True, ret_imm=False,
                 reg_aliases=False, keep_contradictory=False, framed=True,
                 ropblock=False, base=None,
                 badchars=None, badchar_bytes=None, arch=None, symbols=False,
                 raw=False, cache=False, cache_dir=None, jobs=1):
        self.binaries = [binaries] if isinstance(binaries, str) else list(binaries)
        self.base = base
        self.badchars = badchars
        self.badchar_bytes = badchar_bytes
        self.arch = arch
        self.symbols = symbols
        self.raw = raw

        flags = 0
        if all:
            flags |= gadfinder.KEEP_DUPLICATES
        if jop:
            flags |= gadfinder.JOP
        if rop:
            flags |= gadfinder.ROP
        if retf:
            flags |= gadfinder.RETF
        if allow_undeterministic:
            flags |= gadfinder.ALLOW_UNDETERMINISTIC
        if allow_complex_mem:
            flags |= gadfinder.ALLOW_COMPLEX_MEM
        if avoid_canary:
            flags |= gadfinder.AVOID_CANARY
        if ret_imm:
            flags |= gadfinder.ALLOW_RET_IMM
        if reg_aliases:
            flags |= gadfinder.ALLOW_REG_ALIASES
        if keep_contradictory:
            flags |= gadfinder.KEEP_CONTRADICTORY
        if not framed:
            flags |= gadfinder.UNFRAMED
        if ropblock:
            flags |= gadfinder.ROPBLOCK

        self._finder = GadFinder(depth, flags, cache=cache, cache_dir=cache_dir,
                                 jobs=jobs)
        self._gadgets = None
        self._last_ropchain = None

    @classmethod
    def from_args(cls, args):
        ''' Build an instance from a parsed argparse namespace (reuses the
            already-computed flags), as the CLI does. '''
        self = cls.__new__(cls)
        self.binaries = args.binary
        self.base = args.base
        self.badchars = args.badchar
        self.badchar_bytes = args.badchar_bytes
        self.arch = args.arch
        self.symbols = args.symbols
        self.raw = args.raw
        self._finder = GadFinder(args.depth, args.flags,
                                 cache=args.cache, cache_dir=args.cache_dir,
                                 jobs=args.jobs)
        self._gadgets = None
        self._last_ropchain = None
        return self

    @property
    def finder(self) -> GadFinder:
        return self._finder

    def gadgets(self, refresh=False):
        ''' All gadgets in the binaries (scanned once, then cached). '''
        if self._gadgets is None or refresh:
            self._gadgets = self._finder.find(
                self.binaries, base=self.base, badchars=self.badchars,
                badchar_bytes=self.badchar_bytes, arch=self.arch,
                symbols=self.symbols, raw=self.raw)
        return self._gadgets

    def describe(self):
        ''' One metadata dict per input binary (format, architecture, pointer
            width, instruction alignment, executable sections). Used for
            verbose reporting; does not scan for gadgets. '''
        bases = gadfinder.normalize_bases(self.binaries, self.base)
        ropblock, framed = self._finder.ropblock, self._finder.framed
        return [Binary(fn, b, self.arch, self.raw).describe(ropblock=ropblock, framed=framed)
                for fn, b in zip(self.binaries, bases)]

    def find_op(self, op, operands=None):
        ''' Gadgets (or ROP chains, for compound ops) implementing `op`.
            `operands` are positional: op1, op2, op3, ... '''
        return self._finder.find_op_from_gadgets(self.gadgets(), op, operands)

    def ropchain(self, ropfile, legacy=False, symbolic=False, alias_window=None,
                 output_payload=False):
        ''' Iterator over ROP chains satisfying the operations in `ropfile`.
            `symbolic` enables the optional Triton-based concolic validation
            pass on each assembled chain (off by default); `alias_window` sets
            the proximity (bytes) for its aliasing/clobber check. `binaries`/
            `base`/etc. are passed through so a `raw(...)` step (see
            RopChain._parse_raw_line) can run its direct literal scan.

            `output_payload` builds the ropper-style stack payload for each
            consumed chain, readable via `last_payload`.

            The RopChain runner is retained on the instance so a caller can read
            `last_symbolic_result` / `last_payload` for the chain it just
            consumed (the output layer uses these after each chain). '''
        self._last_ropchain = RopChain(self._finder)
        return self._last_ropchain.search_from_gadgets(
            self.gadgets(), ropfile, legacy=legacy, symbolic=symbolic,
            binaries=self.binaries, base=self.base, badchars=self.badchars,
            badchar_bytes=self.badchar_bytes, arch=self.arch, raw=self.raw,
            alias_window=alias_window, output_payload=output_payload)

    @property
    def last_symbolic_result(self):
        ''' The SymbolicResult of the most recently consumed --ropchain
            solution, or None when symbolic validation was off / no chain has
            been pulled yet. '''
        return None if self._last_ropchain is None \
            else self._last_ropchain.last_symbolic_result

    @property
    def last_payload(self):
        ''' The ropper-style stack payload of the most recently consumed
            --ropchain solution, or None when payload output was off / no chain
            has been pulled yet (see RopChain._payload_check). '''
        return None if self._last_ropchain is None \
            else self._last_ropchain.last_payload
