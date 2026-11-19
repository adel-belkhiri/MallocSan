// SPDX-License-Identifier: GPL-3.0-or-later
#include "e9plugin.h"
#include <sys/mman.h>
#include <climits>
#include <cstdlib>
#include <cstring>
#include <map>
#include <vector>

using namespace e9tool;

struct Prepared {
    intptr_t target;
    std::vector<uint8_t> bytes;
};
static std::map<intptr_t, Prepared> functions;
static const char *manifest;

extern void *e9_plugin_init(const Context *cxt)
{
    if (cxt->api != API_VERSION)
        error("unsupported E9 plugin API");
    manifest = getenv("MALLOCSAN_E9_MANIFEST");
    if (!manifest)
        error("set MALLOCSAN_E9_MANIFEST to an output filename");
    return nullptr;
}

extern intptr_t e9_plugin_match(const Context *cxt)
{
    const auto *i = cxt->I;
    // Legacy scalar MOVSD with a bare GPR address. Widening preserves its
    // memory-load upper-lane clearing and memory-store semantics.
    if (i->mnemonic == MNEMONIC_MOVSD && i->size == 4 &&
        i->data[0] == 0xf2 && i->data[1] == 0x0f &&
        (i->data[2] == 0x10 || i->data[2] == 0x11) &&
        i->hasMODRM() && i->encoding.offset.modrm == 3 &&
        !i->relative && !i->hasSIB() && !i->hasDISP() && !i->hasIMM()) {
        uint8_t modrm = i->getMODRM();
        return !(modrm & 0xc0) && (modrm & 7) != 4 && (modrm & 7) != 5;
    }
    // Simple scalar register/memory MOV and ADD.
    if (i->mnemonic != MNEMONIC_MOV && i->mnemonic != MNEMONIC_ADD)
        return 0;
    if (i->relative || !i->hasMODRM() ||
        i->encoding.offset.opcode != 1 || !i->hasREX() ||
        i->encoding.offset.rex != 0 || i->hasSIB() || i->hasIMM())
        return 0;
    uint8_t modrm = i->getMODRM();
    uint8_t opcode = i->data[i->encoding.offset.opcode];
    if ((modrm & 7) == 4 || (modrm & 7) == 5 ||
        (opcode != 0x89 && opcode != 0x8b && opcode != 0x03))
        return 0;
    if (i->size >= 5)
        return (modrm & 0xc0) == 0x80 && i->encoding.size.disp == 4;
    return (modrm & 0xc0) == 0 && !i->hasDISP();
}

extern void e9_plugin_code(const Context *cxt)
{
    fputs("233, \"$prepared_target\",", cxt->out);
}

extern void e9_plugin_patch(const Context *cxt)
{
    const auto *i = cxt->I;
    auto found = functions.find(i->address);
    if (found == functions.end()) {
        if (functions.size() >= 64)
            error("prepared manifest supports at most 64 functions");
        Prepared p;
        p.target = 0x20000000 + functions.size() * 4096;
        p.bytes.assign(i->data, i->data + i->size);
        if (i->size < 5) {
            p.bytes[i->encoding.offset.modrm] |= 0x80; // mod=10, disp32
            p.bytes.insert(p.bytes.end(), 4, 0);
        }
        intptr_t continuation = i->address + i->size;
        int64_t offset = continuation - (p.target + p.bytes.size() + 5);
        if (offset < INT32_MIN || offset > INT32_MAX)
            error("prepared continuation outside rel32 range");
        p.bytes.push_back(0xe9);
        int32_t disp = offset;
        auto raw = reinterpret_cast<const uint8_t *>(&disp);
        p.bytes.insert(p.bytes.end(), raw, raw + sizeof(disp));
        found = functions.emplace(i->address, p).first;
    }
    fprintf(cxt->out, "\"$prepared_target\":{\"rel32\":\"0x%lx\"},",
            found->second.target);
}

extern void e9_plugin_event(const Context *cxt, Event event)
{
    if (event != EVENT_PATCHING_COMPLETE)
        return;
    FILE *fp = fopen(manifest, "w");
    if (!fp)
        error("cannot create prepared manifest");
    fputs("# ELF-relative-address size name\n", fp);
    for (const auto &entry : functions) {
        const auto &p = entry.second;
        sendReserveMessage(cxt->out, p.target, p.bytes.data(), p.bytes.size(),
                           PROT_READ | PROT_EXEC);
        fprintf(fp, "%lx %zu e9_original_%lx\n",
                p.target, p.bytes.size(), entry.first);
    }
    if (fclose(fp))
        error("cannot finish prepared manifest");
}
