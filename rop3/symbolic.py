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

from rop3.arch import arch_singleton

from .gadget import Gadget

try:
    from triton import (
            TritonContext, ARCH, Instruction, MemoryAccess, EXCEPTION,
        )
    TRITON_AVAILABLE = True
except ImportError:
    TRITON_AVAILABLE = False


# A fixed, page-aligned base for the emulated stack. The real runtime stack
# address is unknown; we pin one here so the analyzer can name each cell each
# push/pop/ret touches (its offset from this base) and lay the return addresses
# out at the right slots before re-executing the chain.
_STACK_BASE = {
    4: 0x7ff00000,
    8: 0x00007ffffff00000,
}


class SymbolicMemoryAccess:
    ''' One annotated memory touch observed while emulating the chain. '''
    def __init__(self, gadget_vaddr, insn_addr, kind, address, size, value, base,
                 from_frame=False, intended=False):
        self.gadget_vaddr = gadget_vaddr    # gadget the access belongs to
        self.insn_addr = insn_addr          # instruction that performed it
        self.kind = kind                    # 'read' | 'write'
        self.address = address              # concrete accessed address
        self.size = size                    # access width in bytes
        self.value = value                  # concrete value (loaded/stored)
        # Whether the gadget that performed this access realizes a store
        # operation -- one whose ROPLang recipe writes memory by design (`st`),
        # as carried on Gadget.intends_memory_write. A body store by such a
        # gadget is the chain's *intended* memory write, not an unexpected side
        # effect, so it is reported separately (see is_intended_write). Default
        # False: a non-store gadget, or any synthetic/hand-built access.
        self.intended = intended
        # Whether the instruction that performed this access is a *framing*
        # instruction -- the gadget's necessary stack machinery (the terminator
        # and any stacked return-address restore), as marked by the Gadget's
        # `frame` mask. A framing access is the chain's own pop/ret traffic by
        # construction; a non-framing (body) access is where real side effects
        # and pointer dereferences live. See SymbolicAnalyzer for why this
        # structural signal is used instead of the address alone.
        self.from_frame = from_frame
        # Offset from the emulated stack base. Non-negative offsets are the
        # forward stack the chain walks (pops/rets); a store below the base or an
        # access far from it is off-stack (an ordinary memory write/read).
        self.stack_offset = address - base if base is not None else None

    @property
    def on_stack(self) -> bool:
        return self.stack_offset is not None and self.stack_offset >= 0

    @property
    def is_intended_write(self) -> bool:
        ''' A memory write the chain *asked for*: a body store by a gadget that
            realizes a store operation (`intended`). It is the chain's intended
            effect -- e.g. the `mov [rsi+0x20], rdi` that realizes `st` -- not an
            unexpected side effect, so it is reported in its own category. A
            framing store is machinery, never this. '''
        return self.kind == 'write' and not self.from_frame and self.intended

    @property
    def is_side_effect(self) -> bool:
        ''' A memory write the chain performs as an *unintended* side effect --
            a store by a body (non-framing) instruction that is not itself the
            point of a store operation. A framing instruction's store is the
            gadget's own stack machinery (e.g. an AArch64 `stp x29, x30, [sp,
            #-16]!` frame save), excluded by the frame mask rather than by
            guessing from the address; a store a `st` op requested is excluded
            by its gadget's provenance (is_intended_write). Reads mutate nothing
            and are never side effects. '''
        return self.kind == 'write' and not self.from_frame and not self.intended

    @property
    def is_dereference(self) -> bool:
        ''' A genuine pointer dereference: an off-stack memory access performed
            by a body instruction (e.g. `mov [rdi], rax` with rdi not on the
            emulated stack, or a null dereference). These are the accesses a user
            mines to spot chains that fault on a bad pointer.

            A framing instruction's access is excluded even when it lands
            off-stack: it is the gadget's own return machinery (e.g. a `ret` or
            frame-restore load reading a slot a stack pivot moved off the
            emulated window), not a wild pointer. Keying this on the frame mask
            rather than the address alone stops those from being reported as
            spurious dereferences.

            A store a `st` op requested (is_intended_write) is likewise kept
            out: it is the chain's intended memory write, reported in its own
            category rather than mined here as a suspect pointer. Genuine
            off-stack reads and *unintended* off-stack writes still qualify. '''
        return (not self.from_frame and not self.on_stack
                and not self.is_intended_write)

    def to_dict(self) -> dict:
        return {
            'gadget': hex(self.gadget_vaddr),
            'insn': hex(self.insn_addr),
            'kind': self.kind,
            'address': hex(self.address),
            'size': self.size,
            'value': hex(self.value),
            'from_frame': self.from_frame,
            'intended': self.intended,
            'stack_offset': (hex(self.stack_offset)
                             if self.on_stack else None),
            'dereference': self.is_dereference,
            'side_effect': self.is_side_effect,
            'intended_write': self.is_intended_write,
        }

    def __str__(self) -> str:
        if self.on_stack:
            where = f'[sp+{hex(self.stack_offset)}]'
            tag = self.kind
        else:
            where = hex(self.address)
            tag = f'{self.kind}*'            # `*` marks an off-stack dereference
        return (f'{tag:<6} {where} ({self.size}B) = {hex(self.value)} '
                f'@ {hex(self.insn_addr)}')


class AliasingWarning:
    '''
    A memory read whose value may not be what the chain intends because a prior
    off-stack write touched (or wrote near) the same region.

      read        the SymbolicMemoryAccess that read the region
      writes      the prior off-stack write(s) implicated
      relation    'overlap' -- a write's byte range intersects the read's (the
                              region was written more than once before the read,
                              or a write only partially covers it); or
                  'near'    -- a write landed within the proximity window of the
                              read's range but did not overlap it ("an address
                              that is close")
      distance    gap in bytes between the write and the read ranges (0 for an
                  overlap; the nearest write's gap for 'near')
    '''
    def __init__(self, read, writes, relation, distance):
        self.read = read
        self.writes = list(writes)
        self.relation = relation
        self.distance = distance

    def to_dict(self) -> dict:
        return {
            'relation': self.relation,
            'distance': self.distance,
            'read': self.read.to_dict(),
            'writes': [w.to_dict() for w in self.writes],
        }

    def __str__(self) -> str:
        reads_at = hex(self.read.address)
        wrote_at = ', '.join(hex(w.address) for w in self.writes)
        if self.relation == 'overlap':
            detail = f'clobbered by write(s) at {wrote_at}'
        else:
            detail = f'write(s) at {wrote_at} within {self.distance}B'
        return (f'read {reads_at} ({self.read.size}B) @ '
                f'{hex(self.read.insn_addr)}: {detail}')


class SymbolicResult:
    '''
    Outcome of concolically emulating a candidate ROP chain.

      base            concrete addressing anchor for the emulated stack pointer
      stack_layout    ordered return-address slots the chain requires, each a
                      dict {offset, address, target, gadget_index} -- discovered
                      in the first pass and filled with the next gadget's address
                      for the second pass
      memory_accesses list[SymbolicMemoryAccess] observed in the second pass
      aliasing_warnings list[AliasingWarning] -- reads whose value a prior
                      off-stack write may have clobbered (or written near); the
                      chain's memory side-effect hazards
      pivots          transitions whose gadget redirects the stack pointer other
                      than by the implicit push/pop/ret adjustment (`leave`,
                      `mov rsp, *`, `add/sub rsp, *`, `pop rsp`, ...); a
                      structural property, independent of reachability. Each a
                      dict {gadget_index, address, target}
      reached         whether, once the return slots are filled, control threads
                      through every gadget to the last
      supported       False when the arch/Triton is unavailable (analysis
                      skipped rather than performed)
      error           a message when analysis could not complete
    '''
    def __init__(self, base=None, stack_layout=None, memory_accesses=None,
                 pivots=None, reached=False, supported=True, error=None,
                 aliasing_warnings=None):
        self.base = base
        self.stack_layout = stack_layout or []
        self.memory_accesses = memory_accesses or []
        self.aliasing_warnings = aliasing_warnings or []
        self.pivots = pivots or []
        self.reached = reached
        self.supported = supported
        self.error = error

    @property
    def memory_writes(self) -> list:
        ''' Just the store accesses (framing stores included). '''
        return [m for m in self.memory_accesses if m.kind == 'write']

    @property
    def memory_side_effects(self) -> list:
        ''' The chain's *unintended* memory side effects: stores by body
            (non-framing) instructions that are not the point of a store op. A
            framing store is the gadget's own stack machinery (excluded by the
            frame mask); a store a `st` op requested is the chain's intended
            effect (excluded by its gadget's provenance) -- see
            SymbolicMemoryAccess.is_side_effect and intended_writes. '''
        return [m for m in self.memory_accesses if m.is_side_effect]

    @property
    def intended_writes(self) -> list:
        ''' The chain's *intended* memory writes: body stores by gadgets that
            realize a store operation (`st`). These are the point of the chain,
            reported apart from the unexpected memory_side_effects -- see
            SymbolicMemoryAccess.is_intended_write. '''
        return [m for m in self.memory_accesses if m.is_intended_write]

    @property
    def memory_reads(self) -> list:
        ''' Just the load accesses. '''
        return [m for m in self.memory_accesses if m.kind == 'read']

    @property
    def dereferences(self) -> list:
        ''' Off-stack accesses by body instructions -- the genuine pointer
            dereferences (reads and writes) a user mines to spot chains that
            fault on a bad pointer. The frame mask keeps the gadget's own
            return/frame-restore traffic out even when a pivot moves it
            off the emulated stack window. '''
        return [m for m in self.memory_accesses if m.is_dereference]

    def to_dict(self) -> dict:
        return {
            'supported': self.supported,
            'error': self.error,
            'base': None if self.base is None else hex(self.base),
            'reached': self.reached,
            'stack_layout': [
                {
                    'offset': hex(s['offset']),
                    'address': hex(s['address']),
                    'target': hex(s['target']),
                    'gadget_index': s['gadget_index'],
                }
                for s in self.stack_layout
            ],
            'pivots': [
                {
                    'gadget_index': p['gadget_index'],
                    'address': hex(p['address']),
                    'target': hex(p['target']),
                }
                for p in self.pivots
            ],
            'memory_accesses': [m.to_dict() for m in self.memory_accesses],
            'aliasing_warnings': [a.to_dict() for a in self.aliasing_warnings],
        }

    def report_lines(self) -> list[str]:
        ''' The full human-readable memory report, printed after every chain
            (always, not only under --verbose): the required stack layout, the
            off-stack dereferences a user mines, the intended memory writes a
            store op requested, the unexpected memory writes (side effects),
            any aliasing/clobber warnings, stack pivots, and whether control
            reaches the final gadget. '''
        if not self.supported:
            return [f'symbolic analysis skipped: {self.error}']
        if self.error:
            return [f'symbolic analysis incomplete: {self.error}']
        lines = [f'concolic emulation (stack base {hex(self.base)}):']
        if self.stack_layout:
            lines.append('  required stack layout:')
            for s in self.stack_layout:
                where = (f'[sp+{hex(s["offset"])}]' if s['offset'] >= 0
                         else hex(s['address']))
                lines.append(f'    {where} -> {hex(s["target"])} '
                             f'(gadget #{s["gadget_index"]})')
        derefs = self.dereferences
        if derefs:
            lines.append('  memory dereferences (off-stack reads/writes to mine):')
            for m in derefs:
                lines.append(f'    {m}')
        if self.intended_writes:
            lines.append('  intended memory writes (requested by store ops):')
            for m in self.intended_writes:
                lines.append(f'    {m}')
        if self.memory_side_effects:
            lines.append('  memory writes (side effects):')
            for m in self.memory_side_effects:
                lines.append(f'    {m}')
        if self.aliasing_warnings:
            lines.append('  aliasing/clobber warnings:')
            for a in self.aliasing_warnings:
                lines.append(f'    {a}')
        if self.pivots:
            lines.append('  stack pivots (control does not reach the next gadget):')
            for p in self.pivots:
                lines.append(f'    gadget #{p["gadget_index"]} @ '
                             f'{hex(p["address"])} -> {hex(p["target"])}')
        lines.append('  final gadget reached: '
                     f'{"yes" if self.reached else "NO"}')
        return lines


class SymbolicAnalyzer:
    '''
    Concolically validates a resolved ROP chain (a list of Gadgets) with Triton.

    The chain is emulated over concrete state -- the stack pointer is pinned to a
    concrete base and every other register and memory location starts at zero.
    Validation runs the chain twice:

      1. **Layout pass.** Emulate the gadgets in order and, at each gadget's
         return, record the stack slot the return address is popped from -- for
         x86 the address the `ret` pops, for AArch64 the slot the link register
         was loaded from. This yields the exact stack layout the chain needs.

      2. **Verification pass.** Fill each discovered slot with the address of the
         next gadget, then emulate the whole chain again and watch where control
         lands. The chain is `reached` when, after this fill, every gadget's
         terminator transfers control to the next gadget.

    A gadget is flagged as a **pivot** when it redirects the stack pointer other
    than by the implicit adjustment of a natural stack operation -- a `leave`, or
    an explicit write of the stack pointer (`mov rsp, *`, `add/sub rsp, *`,
    `pop rsp`, ...); see `arch.is_stack_pivot`. This is a structural property of the
    gadget, reported independently of whether the laid-out chain still reaches
    the next gadget.

    Every memory read/write of the verification pass is annotated with its
    concrete address and value, with whether the instruction that performed it
    is a *framing* instruction (the gadget's `frame` mask: the terminator and
    any stacked return-address restore), and with whether its gadget realizes a
    store operation (`Gadget.intends_memory_write`). Those two structural bits --
    not the address alone -- drive the classification: a store by a body
    (non-framing) instruction of a *store op* is an intended memory write
    (`intended_writes`); any other body store is an unexpected memory side
    effect (`memory_side_effects`); and an off-stack body access that is neither
    is a genuine pointer dereference (`dereferences`) a user mines for invalid
    chains. A framing instruction's memory traffic is the chain's own
    pop/ret/frame-restore machinery and is excluded from all -- even when a
    stack pivot moves it off the emulated stack window, where an address-only
    test would wrongly flag it. Reads whose value a prior off-stack write may
    have clobbered (or written near, within a proximity window) are flagged as
    `aliasing_warnings`.
    '''

    # capstone (arch, mode) -> (triton ARCH, sp reg, pc reg, link reg or None)
    def _arch_profile(self, gadget: Gadget):
        if not TRITON_AVAILABLE:
            return None
        cs_arch, cs_mode = gadget.arch, gadget.mode
        if cs_arch == capstone.CS_ARCH_X86:
            if cs_mode == capstone.CS_MODE_64:
                return (ARCH.X86_64, 'rsp', 'rip', None)
            if cs_mode == capstone.CS_MODE_32:
                return (ARCH.X86, 'esp', 'eip', None)
        if cs_arch == capstone.CS_ARCH_ARM64:
            return (ARCH.AARCH64, 'sp', 'pc', 'x30')
        return None

    def analyze_ropchain(self, ropchain: list[Gadget],
                         alias_window=None) -> SymbolicResult:
        ''' `alias_window` is the proximity (in bytes) within which a prior
            off-stack write to a *nearby* address raises an aliasing/clobber
            warning against a read. None resolves to the arch pointer size. '''
        if not TRITON_AVAILABLE:
            return SymbolicResult(supported=False,
                                  error='the Triton library is not installed')
        if not ropchain:
            return SymbolicResult(supported=False, error='empty chain')

        profile = self._arch_profile(ropchain[0])
        if profile is None:
            arch_name = arch_singleton.arch.name if arch_singleton.is_initialized() \
                else 'unknown'
            return SymbolicResult(
                supported=False,
                error=f'symbolic execution is not supported for {arch_name}')

        triton_arch, sp_name, pc_name, lr_name = profile
        ptr = arch_singleton.arch.address_size
        base = _STACK_BASE[ptr]
        window = alias_window if alias_window is not None else ptr

        try:
            layout, accesses, pivots, reached = self._run(
                ropchain, triton_arch, sp_name, pc_name, lr_name, base, ptr)
        except Exception as exc:                        # pragma: no cover
            return SymbolicResult(base=base, supported=True,
                                  error=f'symbolic execution failed: {exc}')

        warnings = self._detect_aliasing(accesses, window)
        return SymbolicResult(base=base, stack_layout=layout,
                              memory_accesses=accesses, pivots=pivots,
                              reached=reached, aliasing_warnings=warnings)

    @staticmethod
    def _detect_aliasing(accesses, window):
        '''
        Correlate the ordered memory accesses to flag reads whose value a prior
        write may have clobbered. Considers **off-stack body accesses only** --
        the chain's own pop/ret stack traffic (framing) is legitimate and would
        otherwise flag every chain. An intended `st` write is a real store, so
        it still counts as a producer/clobber here even though it is reported
        apart from the dereferences a user mines.

        For each off-stack read R over [addr, addr+size):
          * overlapping = prior off-stack writes whose range intersects R;
          * near        = prior off-stack writes within `window` bytes of R but
                          not overlapping ("an address that is close").
        The single most-recent write that *fully covers* R is treated as the
        intended producer, so a clean st(rax) -> ld[rax] is not flagged. A read
        is warned on when the region was written more than once before it, when
        a covering producer is missing (partial overlap -> clobbered bytes), or
        when any nearby write landed within `window`.
        '''
        warnings = []
        writes = []   # prior off-stack writes, in execution order
        for acc in accesses:
            # Off-stack body accesses only: the chain's own pop/ret stack
            # traffic (framing) is legitimate and on-stack accesses are the
            # chain itself. An intended `st` write is excluded from the
            # dereference list a user mines, but it is still a real store, so
            # it is tracked here as a producer/clobber of later reads.
            if acc.from_frame or acc.on_stack:
                continue
            if acc.kind == 'write':
                writes.append(acc)
                continue
            # acc is an off-stack read.
            r0, r1 = acc.address, acc.address + acc.size
            overlapping = []
            near = []
            for w in writes:
                w0, w1 = w.address, w.address + w.size
                if w0 < r1 and r0 < w1:                 # ranges intersect
                    overlapping.append(w)
                else:
                    gap = (r0 - w1) if r0 >= w1 else (w0 - r1)
                    if gap <= window:
                        near.append((w, gap))

            # The intended producer: the latest write that fully covers the read.
            covers = [w for w in overlapping
                      if w.address <= r0 and (w.address + w.size) >= r1]
            producer = covers[-1] if covers else None
            # Overlapping writes other than the sole intended producer are
            # clobbers (region written more than once, or only partial cover).
            clobbers = [w for w in overlapping if w is not producer]
            if clobbers or producer is None and overlapping:
                warnings.append(AliasingWarning(
                    acc, clobbers or overlapping, 'overlap', 0))
            if near:
                nearest = min(g for _, g in near)
                warnings.append(AliasingWarning(
                    acc, [w for w, _ in near], 'near', nearest))
        return warnings

    def _run(self, ropchain, triton_arch, sp_name, pc_name, lr_name, base, ptr):
        # Pass 1: discover where each gadget pops its return address from.
        pass1, _ = self._emulate(triton_arch, sp_name, pc_name, lr_name,
                                 ropchain, base, ptr, fills=None)

        # Lay the chain out: each discovered slot gets the next gadget's address.
        fills = {}
        for i in range(len(ropchain) - 1):
            slot = pass1[i]['slot']
            if slot is not None:
                fills[slot] = ropchain[i + 1].vaddr

        # Pass 2: re-execute with the stack filled and see where control lands.
        pass2, accesses = self._emulate(triton_arch, sp_name, pc_name, lr_name,
                                        ropchain, base, ptr, fills=fills)

        layout = []
        pivots = []
        reached = True   # a single-gadget chain trivially reaches its only gadget
        for i in range(len(ropchain) - 1):
            target = ropchain[i + 1].vaddr
            rec = pass2[i]
            reached_i = rec['pc'] == target
            reached = reached and reached_i
            if rec['slot'] is not None:
                layout.append({
                    'offset': rec['slot'] - base,
                    'address': rec['slot'],
                    'target': target,
                    'gadget_index': i + 1,
                })
            # A pivot: the gadget redirects the stack pointer other than by the
            # implicit push/pop/ret adjustment (leave, mov rsp, add rsp, ...) --
            # a structural property of the gadget, independent of whether the
            # laid-out chain still reaches the next gadget.
            if rec['sp_pivot']:
                pivots.append({'gadget_index': i, 'address': ropchain[i].vaddr,
                               'target': target})

        return layout, accesses, pivots, reached

    def _emulate(self, triton_arch, sp_name, pc_name, lr_name, ropchain, base,
                 ptr, fills):
        '''
        Emulate the whole chain once over concrete state and return, per gadget,
        a record ``{slot, pc, sp_pivot}``:

          slot      the stack address the gadget's return popped its target from
                    (AArch64: the link-register load slot); None when the gadget
                    does not end in a stack-driven return
          pc        the concrete program counter after the gadget executes
          sp_pivot  whether the gadget redirects the stack pointer other than by
                    the implicit push/pop/ret adjustment (arch.is_stack_pivot)

        `fills` (address -> value) pre-populates stack slots before execution;
        pass None to leave the stack zeroed.
        '''
        arch = arch_singleton.arch
        ctx = TritonContext(triton_arch)
        sp_reg = getattr(ctx.registers, sp_name)
        pc_reg = getattr(ctx.registers, pc_name)

        ctx.setConcreteRegisterValue(sp_reg, base)
        for gad in ropchain:
            ctx.setConcreteMemoryAreaValue(gad.vaddr, bytes(gad.bytes))
        if fills:
            for addr, value in fills.items():
                ctx.setConcreteMemoryValue(MemoryAccess(addr, ptr), value)

        records = []
        accesses = []
        lr_slot = None   # AArch64: stack slot the link register was last loaded from

        for gad in ropchain:
            slot = None
            sp_pivot = False
            decodes = gad.decodes
            frame = gad.frame
            for pos, insn in enumerate(decodes):
                if arch.is_stack_pivot(insn):
                    sp_pivot = True

                # Whether this instruction is framing (the gadget's necessary
                # stack machinery) per the Gadget's frame mask. Drives the
                # side-effect / dereference classification of its memory
                # accesses. A synthetic gadget may carry no mask (frame is None);
                # treat every instruction as body then, matching the prior
                # address-only behaviour.
                is_frame = bool(frame[pos]) if frame is not None \
                    and pos < len(frame) else False

                tinst = Instruction(insn.address, bytes(insn.bytes))
                status = ctx.processing(tinst)
                self._collect_accesses(ctx, tinst, gad.vaddr, base, accesses,
                                       is_frame, gad.intends_memory_write)

                # Triton could not process the instruction (unsupported or invalid
                # encoding): the concrete state past it is meaningless, so stop
                # emulating this gadget instead of trusting the later decodes.
                if status != EXCEPTION.NO_FAULT:
                    break

                if lr_name is not None and arch.restores_return_address(insn):
                    lr_slot = self._lr_load_address(arch, insn, tinst, lr_name, ptr)

                if arch.is_return(insn):
                    if lr_name is not None:
                        slot = lr_slot                  # AArch64: ret branches to lr
                    else:
                        loads = [m.getAddress() for m, _ in tinst.getLoadAccess()]
                        slot = min(loads) if loads else None    # x86: ret pops [rsp]
                    lr_slot = None
                    break   # terminator ends the gadget

                # Follow the concrete control flow. Decodes are in program order, so
                # after a straight-line instruction the PC equals the next decode's
                # address; if it does not, the gadget took an internal branch (e.g.
                # `jne` with the tested flag set) and the remaining decodes are not
                # executed. Stop here rather than blindly running them -- otherwise
                # an unreachable terminator would be credited with reaching the next
                # gadget. A `rep` string op is the exception: Triton re-runs it at the
                # same PC once per iteration, so a stationary PC there is not a branch.
                is_rep = insn.mnemonic.split()[0] in ('rep', 'repe', 'repz', 'repne', 'repnz')
                if pos + 1 < len(decodes) and not is_rep and \
                        ctx.getConcreteRegisterValue(pc_reg) != decodes[pos + 1].address:
                    break

            records.append({
                'slot': slot,
                'pc': ctx.getConcreteRegisterValue(pc_reg),
                'sp_pivot': sp_pivot,
            })

        return records, accesses

    # -- helpers -------------------------------------------------------------

    @staticmethod
    def _lr_load_address(arch, insn, tinst, lr_name, ptr):
        ''' Stack address a frame load pulled the link register (x30) from.
            Triton reports a paired `ldp x29, x30, [sp]` as one wide access at the
            base, so derive x30's slot from its position among the load's
            destination registers: x30 is the k-th register operand (0 for `ldr
            x30, [sp,...]`, 1 for the second of an `ldp`), sitting at
            base + k*ptr. '''
        addrs = [mem.getAddress() for mem, _ in tinst.getLoadAccess()]
        if not addrs:
            return None
        load_base = min(addrs)
        # capstone prints the AArch64 link register as `lr`; accept both spellings.
        lr_aliases = {lr_name, 'lr'}
        regops = [op for op in insn.operands if op.type == arch.op_reg]
        for k, op in enumerate(regops):
            if insn.reg_name(op.reg) in lr_aliases:
                return load_base + k * ptr
        return load_base

    @staticmethod
    def _collect_accesses(ctx, tinst, gadget_vaddr, base, out, from_frame,
                          intended=False):
        ''' Annotate every memory read/write the instruction performed with its
            concrete address and value (all emulated state is concrete).
            `from_frame` is the instruction's frame-mask bit -- whether it is one
            of the gadget's framing (stack-machinery) instructions -- and
            classifies each access as side-effect / dereference or chain
            traffic. `intended` is the gadget's store-op provenance
            (Gadget.intends_memory_write): a body store by such a gadget is the
            chain's intended memory write rather than an unexpected side effect
            (see SymbolicMemoryAccess.is_intended_write). '''
        def make(mem, kind):
            return SymbolicMemoryAccess(
                gadget_vaddr, tinst.getAddress(), kind,
                mem.getAddress(), mem.getSize(),
                ctx.getConcreteMemoryValue(mem), base, from_frame, intended)
        for mem, _ in tinst.getLoadAccess():
            out.append(make(mem, 'read'))
        for mem, _ in tinst.getStoreAccess():
            out.append(make(mem, 'write'))
