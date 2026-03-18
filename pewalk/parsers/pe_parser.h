#pragma once

#include <Windows.h>

#define RICH_SIGNATURE_LE 0x68636952
#define DANS_SIGNATURE_LE 0x536E6144
#define XOR_KEY_OFFSET 4
#define PADDING_RICH_DATA_SIZE 16

#define INVALID_RAW_OFFSET_VALUE 0

typedef struct __RICH_HEADER_INFO {
    int size;
    char* ptrToBuffer;
    int entries;
} RICH_HEADER_INFO, *PRICH_HEADER_INFO;

typedef struct __RICH_HEADER_ENTRY {
    WORD  buildID;
    WORD  prodID;
    DWORD useCount;
} RICH_HEADER_ENTRY, *PRICH_HEADER_ENTRY;

typedef struct __RICH_HEADER {
    PRICH_HEADER_ENTRY entries;
} RICH_HEADER, *PRICH_HEADER;

VOID ParseDosHeader(LPVOID pFileAddress);
VOID ParseRichHeader(LPVOID pFileAddress);
LPCWSTR GetRichIdDescription(WORD prodID, WORD buildID);
VOID ParseSectionHeaders(LPVOID pFileAddress);
DWORD RvaToRawOffset(DWORD rva, LPVOID pFileAddress);
LPCSTR GetRelocTypeName(WORD type);