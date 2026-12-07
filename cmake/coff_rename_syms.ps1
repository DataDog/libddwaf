# Unless explicitly stated otherwise all files in this repository are
# dual-licensed under the Apache-2.0 License or BSD-3-Clause License.
#
# This product includes software developed at Datadog (https://www.datadoghq.com/).
# Copyright 2026 Datadog, Inc.

# Renames external references in the COFF objects of a static library, in place:
# the Windows counterpart of objcopy --redefine-sym, which MSVC lacks (used for
# src/destructor_gate.c, see there).
#
# Usage: coff_rename_syms.ps1 -Library LIB -Rename OLD=NEW[,OLD=NEW...]
#
# Names are given undecorated; on x86, the leading underscore is added. Renames
# apply by original name, so they don't chain. Only names stored in the symbol
# table entry itself (at most 8 characters, decoration included) are supported:
# they are rewritten without moving anything in the archive.
# Definitions cannot be renamed without updating the archive's linker index,
# so matching definitions are rejected.
#
# Running it again on its output does nothing: build systems may rerun a
# post-build step without rebuilding the library. It fails if neither OLD nor
# NEW is found, so that a toolchain change can't silently disable the renaming.
# No destination may also be a source, or a second run could rename it again.

param(
    [Parameter(Mandatory = $true)][string]$Library,
    [Parameter(Mandatory = $true)][string[]]$Rename
)

$ErrorActionPreference = 'Stop'

# The C# compiler takes LIB, as set up for MSVC, as its own library search
# path, and fails on its directories that don't exist.
Remove-Item Env:LIB -ErrorAction SilentlyContinue

# C# 5, for Windows PowerShell 5.1.
Add-Type -Language CSharp -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.IO;
using System.Text;

public static class CoffRenameSyms
{
    const ushort MachineI386 = 0x14c;
    const byte ClassExternal = 2;
    const byte ClassWeakExternal = 105;
    static readonly byte[] BigObjClassId = {
        0xC7, 0xA1, 0xBA, 0xD1, 0xEE, 0xBA, 0xA9, 0x4B,
        0xAF, 0x20, 0xFA, 0xF6, 0x6A, 0xA4, 0xDC, 0xB8 };

    // Returns, for each old name, the number of symbols renamed, and, for each
    // new name, the number of references that already had it.
    public static Dictionary<string, int> Run(string path, Dictionary<string, string> renames,
        out Dictionary<string, int> existing)
    {
        byte[] data = File.ReadAllBytes(path);
        if (Ascii(data, 0, 8) != "!<arch>\n") {
            throw new Exception(path + ": not an archive");
        }

        var counts = new Dictionary<string, int>();
        existing = new Dictionary<string, int>();
        foreach (var r in renames) {
            counts[r.Key] = 0;
            existing[r.Value] = 0;
        }

        int off = 8;
        while (off + 60 <= data.Length) {
            string member = Ascii(data, off, 16).TrimEnd(' ');
            int size = int.Parse(Ascii(data, off + 48, 10).Trim());
            int body = off + 60;
            if (body + size > data.Length) {
                throw new Exception(path + ": truncated member at offset " + off);
            }
            // "/", "//", "/<ECSYMBOLS>/", ... are the archive's own members;
            // objects are named "NAME/" or "/OFFSET" (into the long names).
            bool special = member.StartsWith("/") &&
                (member.Length == 1 || !char.IsDigit(member[1]));
            if (!special) {
                RenameInObject(data, body, size, renames, counts, existing, member);
            }
            off = body + size + (size & 1);
        }

        foreach (int n in counts.Values) {
            if (n > 0) {
                File.WriteAllBytes(path, data);
                break;
            }
        }
        return counts;
    }

    static void RenameInObject(byte[] d, int b, int size, Dictionary<string, string> renames,
        Dictionary<string, int> counts, Dictionary<string, int> existing, string member)
    {
        ushort machine;
        int symtab, nsyms, entry;
        if (U16(d, b) == 0 && U16(d, b + 2) == 0xFFFF) {
            ushort version = U16(d, b + 4);
            if (version == 0) {
                return; // an import object: no symbol table
            }
            if (version < 2 || !Same(d, b + 12, BigObjClassId)) {
                // Most likely an LTCG (/GL) object, whose symbols can't be
                // renamed.
                throw new Exception("member " + member + ": unsupported object format");
            }
            // ANON_OBJECT_HEADER_BIGOBJ
            machine = U16(d, b + 6);
            symtab = I32(d, b + 48);
            nsyms = I32(d, b + 52);
            entry = 20;
        } else {
            machine = U16(d, b);
            symtab = I32(d, b + 8);
            nsyms = I32(d, b + 12);
            entry = 18;
        }
        if (nsyms == 0) {
            return;
        }
        if (symtab < 0 || symtab + (long)nsyms * entry > size) {
            throw new Exception("member " + member + ": bad symbol table");
        }

        string prefix = machine == MachineI386 ? "_" : "";
        int strtab = b + symtab + nsyms * entry;
        for (int i = 0; i < nsyms; i++) {
            int e = b + symtab + i * entry;
            byte storageClass = d[e + entry - 2];
            byte aux = d[e + entry - 1];
            if (storageClass == ClassExternal || storageClass == ClassWeakExternal) {
                bool inline_ = I32(d, e) != 0;
                string name = inline_ ? Ascii(d, e, 8).TrimEnd('\0') : LongName(d, strtab, I32(d, e + 4));
                if (name.StartsWith(prefix)) {
                    string bare = name.Substring(prefix.Length);
                    string target;
                    // References only (section 0, value 0): common symbols
                    // have section 0 but a nonzero value (their size).
                    bool undefined = (entry == 18 ? U16(d, e + 12) == 0 : I32(d, e + 12) == 0)
                        && I32(d, e + 8) == 0;
                    if (undefined && existing.ContainsKey(bare)) {
                        existing[bare]++;
                    }
                    if (renames.TryGetValue(bare, out target)) {
                        if (!undefined) {
                            throw new Exception("member " + member + ": " + name +
                                " is a definition, which cannot be renamed without updating the archive index");
                        }
                        if (!inline_) {
                            throw new Exception("member " + member + ": " + name +
                                " is in the string table, which isn't supported");
                        }
                        byte[] nb = Encoding.ASCII.GetBytes(prefix + target);
                        if (nb.Length > 8) {
                            throw new Exception(prefix + target + " is longer than 8 characters");
                        }
                        Array.Clear(d, e, 8);
                        Array.Copy(nb, 0, d, e, nb.Length);
                        counts[bare]++;
                    }
                }
            }
            i += aux;
        }
    }

    static string LongName(byte[] d, int strtab, int offset)
    {
        int start = strtab + offset;
        int end = start;
        while (end < d.Length && d[end] != 0) { end++; }
        return Encoding.ASCII.GetString(d, start, end - start);
    }

    static string Ascii(byte[] d, int off, int len) { return Encoding.ASCII.GetString(d, off, len); }
    static ushort U16(byte[] d, int off) { return (ushort)(d[off] | d[off + 1] << 8); }
    static int I32(byte[] d, int off) { return BitConverter.ToInt32(d, off); }

    static bool Same(byte[] d, int off, byte[] expected)
    {
        for (int i = 0; i < expected.Length; i++) {
            if (d[off + i] != expected[i]) { return false; }
        }
        return true;
    }
}
'@

$renames = New-Object 'System.Collections.Generic.Dictionary[string,string]'
foreach ($pair in ($Rename -split ',')) {
    $parts = $pair.Split('=')
    if ($parts.Count -ne 2 -or $parts[0] -eq '' -or $parts[1] -eq '') {
        throw "bad rename: $pair"
    }
    $renames[$parts[0]] = $parts[1]
}
foreach ($new in $renames.Values) {
    if ($renames.ContainsKey($new)) {
        throw "rename target is also a source: $new"
    }
}

$existing = $null
$counts = [CoffRenameSyms]::Run((Resolve-Path $Library).Path, $renames, [ref]$existing)
foreach ($name in $counts.Keys) {
    $new = $renames[$name]
    Write-Output "${Library}: renamed $($counts[$name]) $name symbol(s) to $new ($($existing[$new]) already renamed)"
    if ($counts[$name] -eq 0 -and $existing[$new] -eq 0) {
        throw "${Library}: no symbol $name (or $new) found"
    }
}
