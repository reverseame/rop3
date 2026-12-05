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
import sys
import json
import csv
import struct
import __main__

MAJOR = 2
MINOR = 0
PATCH = 0
VERSION = f'{MAJOR}.{MINOR}.{PATCH}'

# __main__ may lack __file__ when imported as a library or in a spawned
# multiprocessing worker; fall back to a sensible default in that case.
TOOL_NAME = os.path.basename(os.path.realpath(getattr(__main__, '__file__', 'rop3.py')))

HEADER = '\
                          .d8888b.  \n\
                         d88P  Y88b \n\
                              .d88P \n\
888d888 .d88b.  88888b.      8888"  \n\
888P"  d88""88b 888 "88b      "Y8b. \n\
888    888  888 888  888 888    888 \n\
888    Y88..88P 888 d88P Y88b  d88P \n\
888     "Y88P"  88888P"   "Y8888P"  \n\
                888                 \n\
                888                 \n\
                888\n\
\n\
                A tool of RME-DisCo Research Group from University of Zaragoza\n\
                                    <https://reversea.me/>\
'

def show_version():
    print(HEADER)
    print()
    print('Version: {0} v{1}'.format(TOOL_NAME, VERSION))

def _gadget_tuple_line(gadget) -> str:
    ''' "[file @ addr]: <op, op1[, op2], written, read>" for --tuple output. '''
    return (f"[{os.path.basename(gadget.filename)} @ {hex(gadget.vaddr)}]: "
            f"{gadget.tuple_repr()}")

def print_gadget(gadget, fmt='text'):
    print(_gadget_tuple_line(gadget) if fmt == 'tuple' else gadget)

def print_ropchain(ropchain, idx=None, fmt='text'):
    if idx is not None:
        print('#' * 40 + f' Ropchain {idx} ' + '#' * 40)
    for gad in ropchain:
        print_gadget(gad, fmt)
    if idx is not None:
        print()

# Columns used for the CSV output (list fields are space-joined)
_CSV_COLUMNS = ['file', 'vaddr', 'gadget', 'bytes', 'count',
                'symbol', 'op', 'dst', 'src', 'modifies']

def _csv_record(gadget):
    record = gadget.to_dict()
    record['modifies'] = ' '.join(record['modifies'])
    return record

def output_gadgets(gadgets, fmt='text'):
    ''' Emit a flat list of gadgets in the requested format. '''
    if fmt == 'json':
        print(json.dumps([g.to_dict() for g in gadgets], indent=2))
    elif fmt == 'csv':
        writer = csv.DictWriter(sys.stdout, fieldnames=_CSV_COLUMNS,
                                extrasaction='ignore')
        writer.writeheader()
        for gadget in gadgets:
            writer.writerow(_csv_record(gadget))
    elif fmt == 'tuple':
        for gadget in gadgets:
            print(_gadget_tuple_line(gadget))
    else:
        for gadget in gadgets:
            print(gadget)

def _iter_chains_with_symbolic(chains, exhaustive, symbolic_report):
    ''' Lazily yield (chain, symbolic_result) pairs. The generator sets the
        per-chain symbolic result as a side effect of being pulled, so the
        result is read via `symbolic_report` *immediately after* each chain is
        produced (before the next pull overwrites it). Honors the --exhaustive
        laziness contract: without it, only the first chain is consumed. '''
    get = symbolic_report if symbolic_report is not None else (lambda: None)
    for idx, chain in enumerate(chains, 1):
        yield chain, get()
        if not exhaustive:
            break


def output_ropchains(chains, fmt='text', exhaustive=False, symbolic_report=None):
    ''' Emit ROP chains (each a list of gadgets) in the requested format.
        Without --exhaustive only the first chain is consumed, preserving the
        laziness of the search generator for every format (not just text/tuple):
        changing only the output format must not turn a first-solution query
        into a full exhaustive search.

        `symbolic_report` is an optional zero-arg getter returning the
        SymbolicResult for the chain just produced (--symbolic). When given, the
        full memory report is printed after each chain (text/tuple) or embedded
        per chain (json) -- always, independent of --verbose. '''
    pairs = _iter_chains_with_symbolic(chains, exhaustive, symbolic_report)

    if fmt == 'json':
        records = []
        for chain, result in pairs:
            record = {'chain': [g.to_dict() for g in chain]}
            if result is not None:
                record['symbolic'] = result.to_dict()
            records.append(record)
        # Preserve the historical shape (a bare list of chains) when symbolic
        # reporting is off, so existing JSON consumers are unaffected.
        if symbolic_report is None:
            print(json.dumps([r['chain'] for r in records], indent=2))
        else:
            print(json.dumps(records, indent=2))
    elif fmt == 'csv':
        writer = csv.DictWriter(sys.stdout, fieldnames=['chain'] + _CSV_COLUMNS,
                                extrasaction='ignore')
        writer.writeheader()
        for idx, (chain, _result) in enumerate(pairs, 1):
            for gadget in chain:
                record = _csv_record(gadget)
                record['chain'] = idx
                writer.writerow(record)
    else:  # 'text' or 'tuple'
        # Non-exhaustive prints the single chain without a "Ropchain N" header,
        # as before; exhaustive numbers each one.
        for idx, (chain, result) in enumerate(pairs, 1):
            print_ropchain(chain, idx if exhaustive else None, fmt=fmt)
            if result is not None:
                for line in result.report_lines():
                    print(line)
                print()

def binary_info_lines(info):
    ''' Render a Binary.describe() dict as a list of human-readable lines for
        verbose reporting. '''
    fmt = info.get('format') or 'unknown'
    head = f"{os.path.basename(info['filename'])}: {fmt}, {info['arch']}, {info['bits']}-bit"
    if info.get('endianness'):
        head += f", {info['endianness']}-endian"
    lines = [head]

    detail = f"instruction alignment: {info['alignment']} byte(s)"
    if info.get('algorithm'):
        detail += f", {info['algorithm']} scan"
    if 'entry' in info:
        detail = (f"entry: {hex(info['entry'])}, "
                  f"image base: {hex(info['image_base'])}, " + detail)
    lines.append(detail)

    sections = info['sections']
    total = sum(s['size'] for s in sections)
    lines.append(f"{len(sections)} executable section(s), {total} bytes total")
    for s in sections:
        name = s['name'] or 'section'
        lines.append(f"  {name} @ {hex(s['vaddr'])} ({s['size']} bytes)")
    return lines

def pretty_addr(addr, size=8):
    ''' `size` is the pointer width in bytes (4 for 32-bit, 8 for 64-bit). '''
    if size == 4:
        padding = 8
    elif size == 8:
        padding = 16
    else:
        raise ValueError(f'unsupported address size: {size}')

    return f'{int(addr):#0{padding}x}'

def pack_addr(addr, size=8):
    ''' `size` is the pointer width in bytes (4 for 32-bit, 8 for 64-bit). '''
    if size == 4:
        formater = '<I'
    elif size == 8:
        formater = '<Q'
    else:
        raise ValueError(f'unsupported address size: {size}')

    return struct.pack(formater, addr)

def pack_fmt(size=8, endianness='little'):
    ''' The struct format string for one stack word: 'Q' (8-byte) or 'I'
        (4-byte) with the byte-order prefix for `endianness`. Mirrors the width
        logic of pack_addr, used to render ropper-style --output-payload lines
        (`pack('<Q', ...)`). '''
    if size == 8:
        code = 'Q'
    elif size == 4:
        code = 'I'
    else:
        raise ValueError(f'unsupported address size: {size}')
    prefix = '>' if endianness == 'big' else '<'
    return prefix + code

def output_payload(chains, payload_report, exhaustive=False, symbolic_report=None):
    ''' Emit an assembled ROP chain as a ropper-style Python `struct` payload
        (--output-payload): a runnable script of `pack(...)` lines with the exact
        stack frame -- gadget addresses, the constants `lc` loads, and correctly
        sized padding for side-effect pops and stack adjustments.

        `payload_report` is a zero-arg getter returning the payload layout
        (RopChain.last_payload) for the chain just produced; it is read
        immediately after each chain is pulled, mirroring the --symbolic report
        contract. `symbolic_report` is the same kind of getter for the
        SymbolicResult (--symbolic): when given, its memory report is appended
        after each payload as `#` comment lines, so the output stays valid Python
        while still surfacing the concolic validation. Honors the --exhaustive
        laziness contract: without it, only the first chain is consumed (a
        payload is a single concrete artifact). '''
    for idx, chain in enumerate(chains, 1):
        payload = payload_report()
        result = symbolic_report() if symbolic_report is not None else None
        _print_payload(payload, idx if exhaustive else None)
        if result is not None:
            print('# --- symbolic validation (--symbolic) ---')
            for line in result.report_lines():
                print(f'# {line}')
            print()
        if not exhaustive:
            break

def _print_payload(payload, idx=None):
    if idx is not None:
        print('#' * 40 + f' Payload {idx} ' + '#' * 40)

    if not payload:
        print('# no payload available for this chain')
        print()
        return
    if not payload.get('supported', False):
        print(f"# {payload.get('reason', 'payload output not supported')}")
        print()
        return

    size = payload['word']
    fmt = pack_fmt(size, payload.get('endianness', 'little'))
    mask = (1 << (size * 8)) - 1
    hexw = size * 2
    pad_word = int(('41' * size), 16)          # 0x4141...  recognizable filler
    unset_word = 0xdeadbeefdeadbeef & mask      # 0xdead...  "fill me in"

    def fmt_word(value):
        return f'0x{(value & mask):0{hexw}x}'

    print('#!/usr/bin/env python3')
    print('from struct import pack')
    print()
    print("p = b''")
    for word in payload['words']:
        role = word['role']
        value = word['value']
        if value is None:
            value = unset_word if role == 'value' else pad_word
        line = f"p += pack('{fmt}', {fmt_word(value)})"
        comment = word.get('comment')
        if role == 'unknown':
            comment = f'!! {comment}'
        if comment:
            line += f'  # {comment}'
        print(line)
    print()

def read_file(filename, flags='r'):
    with open(filename, flags) as f:
        return f.read()
