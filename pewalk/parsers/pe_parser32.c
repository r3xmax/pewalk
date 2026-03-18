#include "pe_parser32.h"
#include "pe_parser.h"
#include <stdio.h>

VOID ParseNtHeaders32(LPVOID pFileAddress){
    
    // Parsing

    // Get Nt Header Pointer
    PIMAGE_DOS_HEADER dosHeader = (PIMAGE_DOS_HEADER)pFileAddress;
    PIMAGE_NT_HEADERS32 ntHeaders = (PIMAGE_NT_HEADERS32)((BYTE*)pFileAddress + dosHeader->e_lfanew);

    // Nt Headers -> PE Signature
    DWORD Signature = ntHeaders->Signature;

    // Nt Headers -> File Header
    PIMAGE_FILE_HEADER FileHeader = &ntHeaders->FileHeader;
    WORD fhMachine = FileHeader->Machine;
    WORD fhNumberOfSections = FileHeader->NumberOfSections;
    DWORD fhTimeDateStamp = FileHeader->TimeDateStamp;
    WORD fhSizeOfOptionalHeader = FileHeader->SizeOfOptionalHeader;

    // Nt Headers -> Optional Header
    PIMAGE_OPTIONAL_HEADER32 OptionalHeader = &ntHeaders->OptionalHeader;
    DWORD ohMagic = OptionalHeader->Magic;
    DWORD ohSizeOfCode = OptionalHeader->SizeOfCode;
    DWORD ohSizeOfInitializedData = OptionalHeader->SizeOfInitializedData;
    DWORD ohSizeOfUninitializedData = OptionalHeader->SizeOfUninitializedData;
    DWORD ohAddressOfEntryPoint = OptionalHeader->AddressOfEntryPoint;
    DWORD ohBaseOfCode = OptionalHeader->BaseOfCode;
    DWORD ohBaseOfData = OptionalHeader->BaseOfData;
    DWORD ohImageBase = OptionalHeader->ImageBase;
    DWORD ohSectionAlignment = OptionalHeader->SectionAlignment;
    DWORD ohFileAlignment = OptionalHeader->FileAlignment;
    DWORD ohSizeOfImage = OptionalHeader->SizeOfImage;
    DWORD ohSizeOfHeaders = OptionalHeader->SizeOfHeaders;

    // Nt Headers -> Data Directories
    IMAGE_DATA_DIRECTORY entry_export = ntHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    IMAGE_DATA_DIRECTORY entry_import = ntHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    IMAGE_DATA_DIRECTORY entry_resource = ntHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE];
    IMAGE_DATA_DIRECTORY entry_exception = ntHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
    IMAGE_DATA_DIRECTORY entry_security = ntHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY];
    IMAGE_DATA_DIRECTORY entry_basereloc = ntHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
    IMAGE_DATA_DIRECTORY entry_debug = ntHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG];
    IMAGE_DATA_DIRECTORY entry_architecture = ntHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_ARCHITECTURE];
    IMAGE_DATA_DIRECTORY entry_globalptr = ntHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_GLOBALPTR];
    IMAGE_DATA_DIRECTORY entry_tls = ntHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS];
    IMAGE_DATA_DIRECTORY entry_load_config = ntHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG];
    IMAGE_DATA_DIRECTORY entry_bound_import = ntHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT];
    IMAGE_DATA_DIRECTORY entry_iat = ntHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IAT];
    IMAGE_DATA_DIRECTORY entry_delay_import = ntHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT];
    IMAGE_DATA_DIRECTORY entry_com_descriptor = ntHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR];
    
    // Print results
    printf("\n[+] --- NT Headers (IMAGE_NT_HEADERS32) ---\n\n");
    printf("\t+ PE Signature: 0x%08X (%c%c\\%u\\%u)\n\n", Signature, ((BYTE*)&Signature)[0], ((BYTE*)&Signature)[1], ((BYTE*)&Signature)[2], ((BYTE*)&Signature)[3]);
    printf("\t[i] File Header:\n");
    printf("\t\t+ Machine: 0x%04X (x86)\n", fhMachine);
    printf("\t\t+ NumberOfSections: %hu (0x%04X)\n", fhNumberOfSections, fhNumberOfSections);
    printf("\t\t+ TimeDateStamp: %u\n", fhTimeDateStamp);
    printf("\t\t+ SizeOfOptionalHeader: %hu bytes\n\n", fhSizeOfOptionalHeader);
    printf("\t[i] Optional Header:\n");
    printf("\t\t+ Magic: 0x%X (PE32)\n", ohMagic);
    printf("\t\t+ SizeOfCode (.text): %u bytes\n", ohSizeOfCode);
    printf("\t\t+ SizeOfInitializedData (.data): %u bytes\n", ohSizeOfInitializedData);
    printf("\t\t+ SizeOfUninitializedData (.bss): %u bytes\n", ohSizeOfUninitializedData);
    printf("\t\t+ AddressOfEntryPoint: 0x%08X\n", ohAddressOfEntryPoint);
    printf("\t\t+ BaseOfCode (RVA of .text): 0x%08X\n", ohBaseOfCode);
    printf("\t\t+ BaseOfData (RVA of .data): 0x%08X\n", ohBaseOfData);
    printf("\t\t+ ImageBase: 0x%08X\n", ohImageBase);
    printf("\t\t+ SectionAlignment: %u (0x%X)\n", ohSectionAlignment, ohSectionAlignment);
    printf("\t\t+ FileAlignment: %u (0x%X)\n", ohFileAlignment, ohFileAlignment);
    printf("\t\t+ SizeOfImage: %u bytes\n", ohSizeOfImage);
    printf("\t\t+ SizeOfHeaders: %u bytes\n", ohSizeOfHeaders);

    // Data Directory Table Header
    printf("\n\t[i] Data Directories:\n\n");
    printf("\t %-20s  %-12s  %-12s\n", " [Directory Entry]", "[Address]", "[Size]");
    printf("\t %-20s  %-12s  %-12s\n", " ----------------", "---------", "--------");

    // Data Directory Table Entry
    printf("\t %-20s  %08X    %8X\n", "Export Directory",    entry_export.VirtualAddress,         entry_export.Size);
    printf("\t %-20s  %08X    %8X\n", "Import Directory",    entry_import.VirtualAddress,         entry_import.Size);
    printf("\t %-20s  %08X    %8X\n", "Resource Directory",  entry_resource.VirtualAddress,       entry_resource.Size);
    printf("\t %-20s  %08X    %8X\n", "Exception Directory", entry_exception.VirtualAddress,      entry_exception.Size);
    printf("\t %-20s  %08X    %8X\n", "Security Directory",  entry_security.VirtualAddress,       entry_security.Size);
    printf("\t %-20s  %08X    %8X\n", "Base Reloc Table",    entry_basereloc.VirtualAddress,      entry_basereloc.Size);
    printf("\t %-20s  %08X    %8X\n", "Debug Directory",     entry_debug.VirtualAddress,          entry_debug.Size);
    printf("\t %-20s  %08X    %8X\n", "Architecture Data",  entry_architecture.VirtualAddress,   entry_architecture.Size);
    printf("\t %-20s  %08X    %8X\n", "Global Ptr",          entry_globalptr.VirtualAddress,      entry_globalptr.Size);
    printf("\t %-20s  %08X    %8X\n", "TLS Directory",       entry_tls.VirtualAddress,            entry_tls.Size);
    printf("\t %-20s  %08X    %8X\n", "Load Config",         entry_load_config.VirtualAddress,    entry_load_config.Size);
    printf("\t %-20s  %08X    %8X\n", "Bound Import",        entry_bound_import.VirtualAddress,   entry_bound_import.Size);
    printf("\t %-20s  %08X    %8X\n", "Import Addr Table",   entry_iat.VirtualAddress,            entry_iat.Size);
    printf("\t %-20s  %08X    %8X\n", "Delay Import",        entry_delay_import.VirtualAddress,   entry_delay_import.Size);
    printf("\t %-20s  %08X    %8X\n", "COM Descriptor",      entry_com_descriptor.VirtualAddress, entry_com_descriptor.Size);
}

VOID ParseImportTable32(LPVOID pFileAddress){

    // Variable set
    DWORD importRawOffset = 0;
    DWORD nameRawOffset = 0;
    PIMAGE_IMPORT_DESCRIPTOR pImportDesc;
    CHAR* dllName = NULL;

    // Get Nt Header Pointer
    PIMAGE_DOS_HEADER dosHeader = (PIMAGE_DOS_HEADER)pFileAddress;
    PIMAGE_NT_HEADERS32 ntHeaders = (PIMAGE_NT_HEADERS32)((BYTE*)pFileAddress + dosHeader->e_lfanew);
    
    DWORD importRva = ntHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;

    if (importRva == 0) {
        printf("\n[INFO] This binary does not contain an Import Directory Table.\n");
        return; 
    }

    importRawOffset = RvaToRawOffset(importRva, pFileAddress);

    if(importRawOffset == INVALID_RAW_OFFSET_VALUE){
        printf("\n[ERROR] The RVA for the Import Directory (0x%08X) is invalid.\n", importRva);
        return;
    }

    pImportDesc = (PIMAGE_IMPORT_DESCRIPTOR)((BYTE*)pFileAddress + importRawOffset);

    printf("\n[+] --- Import Directory Table (IATs & Dependencies) ---\n\n");

    // For each DLL parse name, ILT, IAT, Bound, and Functions.
    for(int dllNr = 0; pImportDesc[dllNr].Name != 0; dllNr++){

        // Print DLL info
        nameRawOffset = RvaToRawOffset(pImportDesc[dllNr].Name, pFileAddress);
        dllName = (CHAR*)pFileAddress + nameRawOffset;
        printf("[i] %s\n", dllName);
        printf("\t+ ILT (Import Lookup Table) RVA: %08X\n", pImportDesc[dllNr].OriginalFirstThunk);
        printf("\t+ IAT (Import Address Table) RVA: %08X\n", pImportDesc[dllNr].FirstThunk);

        if (pImportDesc[dllNr].TimeDateStamp == 0) {
            printf("\t+ Bound: No\n");
        } 
        else if (pImportDesc[dllNr].TimeDateStamp == -1) {
            printf("\tBound: Yes (TimeDateStamp: -1)\n");
        } 
        else {
            printf("\tBound: Yes (Old style / Timestamp: 0x%08X)\n", pImportDesc[dllNr].TimeDateStamp);
        }
        printf("\n");

        // Parse Functions from IAT/ILT
        // Select IAT if ILT is not available
        DWORD thunkRva = pImportDesc[dllNr].OriginalFirstThunk != 0 ? pImportDesc[dllNr].OriginalFirstThunk : pImportDesc[dllNr].FirstThunk;
        PIMAGE_THUNK_DATA32 pThunk = (PIMAGE_THUNK_DATA32)((BYTE*)pFileAddress + RvaToRawOffset(thunkRva, pFileAddress));

        for(int entry = 0; pThunk[entry].u1.AddressOfData != 0; entry++){
    
            if((pThunk[entry].u1.Ordinal & IMAGE_ORDINAL_FLAG32) != 0){
                WORD ordinalNumber = pThunk[entry].u1.Ordinal & 0xFFFF;
                printf("[Ordinal Function] Nr: %hu\n", ordinalNumber);
            } else {
                PIMAGE_IMPORT_BY_NAME pImportByName = (PIMAGE_IMPORT_BY_NAME)((BYTE*)pFileAddress + RvaToRawOffset(pThunk[entry].u1.AddressOfData, pFileAddress));
                printf("\t[func] %s\n", pImportByName->Name);
                printf("\t\t+ Hint: 0x%X\n\n", pImportByName->Hint);
            }
        }
    }
}

VOID ParseBaseReloc32(LPVOID pFileAddress) {

    // Variable set
    PIMAGE_DOS_HEADER dosHeader = (PIMAGE_DOS_HEADER)pFileAddress;
    PIMAGE_NT_HEADERS32 ntHeaders = (PIMAGE_NT_HEADERS32)((BYTE*)pFileAddress + dosHeader->e_lfanew);
    
    // Check if base reloc exists
    DWORD relocRva = ntHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress;
    DWORD relocSize = ntHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size;

    if (relocRva == 0 || relocSize == 0) {
        printf("[ERROR] No Base Relocation Table found.\n");
        return; 
    }

    PIMAGE_BASE_RELOCATION pBlock = (PIMAGE_BASE_RELOCATION)((BYTE*)pFileAddress + RvaToRawOffset(relocRva, pFileAddress));
    DWORD countBlock = 0;
    DWORD bytesParsed = 0;

    printf("\n[+] --- Base Relocation Table ---\n\n");

    while (bytesParsed < relocSize && pBlock->SizeOfBlock >= 8) {
        DWORD numEntries = (pBlock->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(WORD);
        PWORD pEntry = (PWORD)((BYTE*)pBlock + sizeof(IMAGE_BASE_RELOCATION));

        printf("[i] Block Nr %lu\n", countBlock++);
        printf("\t+ Page RVA:      0x%X\n", pBlock->VirtualAddress);
        printf("\t+ Block Size:    %u bytes (0x%X)\n", pBlock->SizeOfBlock, pBlock->SizeOfBlock);
        printf("\t+ No. Entries:   %u\n\n", numEntries);

        printf("\t  %-8s | %-14s | %-10s | %-10s\n", "Entry", "Type", "Offset", "RVA");
        printf("\t  --------------------------------------------------------\n");

        for (DWORD i = 0; i < numEntries; i++) {
            WORD type = pEntry[i] >> 12;
            WORD offset = pEntry[i] & 0x0FFF;
            DWORD finalRva = pBlock->VirtualAddress + offset;

            printf("\t  [%-6u] | %-14s | 0x%-8X | 0x%-8X\n", i, GetRelocTypeName(type), offset, finalRva);
        }

        printf("\n");
        bytesParsed += pBlock->SizeOfBlock;
        pBlock = (PIMAGE_BASE_RELOCATION)((BYTE*)pBlock + pBlock->SizeOfBlock);
    }
}

VOID ParseExportTable32(LPVOID pFileAddress) {
    DWORD exportRva = 0;
    DWORD exportRawOffset = 0;
    PIMAGE_EXPORT_DIRECTORY pExportDir;
    CHAR* realName;
    PWORD  pEOT;
    PDWORD pENT;
    PDWORD pEAT;

    PIMAGE_DOS_HEADER dosHeader = (PIMAGE_DOS_HEADER)pFileAddress;
    PIMAGE_NT_HEADERS32 ntHeaders = (PIMAGE_NT_HEADERS32)((BYTE*)pFileAddress + dosHeader->e_lfanew);

    exportRva = ntHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;

    if (exportRva == 0) {
        printf("\n[INFO] This PE file does not contain an Export Directory Table.\n");
        return;
    }

    exportRawOffset = RvaToRawOffset(exportRva, pFileAddress);

    if (exportRawOffset == INVALID_RAW_OFFSET_VALUE) {
        printf("\n[ERROR] The RVA for the Export Directory (0x%08X) is invalid.\n", exportRva);
        return;
    }

    pExportDir = (PIMAGE_EXPORT_DIRECTORY)((BYTE*)pFileAddress + exportRawOffset);
    realName = (CHAR*)((BYTE*)pFileAddress + RvaToRawOffset(pExportDir->Name, pFileAddress));

    pEOT = (WORD*)((BYTE*)pFileAddress + RvaToRawOffset(pExportDir->AddressOfNameOrdinals, pFileAddress));
    pEAT = (DWORD*)((BYTE*)pFileAddress + RvaToRawOffset(pExportDir->AddressOfFunctions, pFileAddress));
    pENT = (DWORD*)((BYTE*)pFileAddress + RvaToRawOffset(pExportDir->AddressOfNames, pFileAddress));

    printf("\n[+] --- Export Directory ---\n\n");
    printf("\t+ Original File Name: %s\n", realName);
    printf("\t+ Ordinal Base: %u\n", pExportDir->Base);
    printf("\t+ No. of Functions (EAT): %u\n", pExportDir->NumberOfFunctions);
    printf("\t+ No. of Names (ENT): %u\n\n", pExportDir->NumberOfNames);

    CHAR** functionNames = (CHAR**)calloc(pExportDir->NumberOfFunctions, sizeof(CHAR*));
    
    if (functionNames != NULL) {
        for (DWORD i = 0; i < pExportDir->NumberOfNames; i++) {
            WORD eatIndex = pEOT[i];
            if (eatIndex < pExportDir->NumberOfFunctions) {
                functionNames[eatIndex] = (CHAR*)((BYTE*)pFileAddress + RvaToRawOffset(pENT[i], pFileAddress));
            }
        }
    }

    printf("  %-10s | %-10s | %-10s | %-35s\n", "Ordinal", "RVA", "Raw Offset", "Name");
    printf("  ----------------------------------------------------------------------\n");

    for (DWORD eatIndex = 0; eatIndex < pExportDir->NumberOfFunctions; eatIndex++) {
        DWORD rva = pEAT[eatIndex];

        if (rva == 0) {
            continue;
        }

        DWORD ordinal = eatIndex + pExportDir->Base;
        DWORD rawOffset = RvaToRawOffset(rva, pFileAddress);
        
        CHAR* funcName = (functionNames != NULL && functionNames[eatIndex] != NULL) 
                         ? functionNames[eatIndex] 
                         : "[Ordinal Only]";

        printf("  %-10u | 0x%08X | 0x%08X | %-35s\n", ordinal, rva, rawOffset, funcName);
    }

    if (functionNames != NULL) {
        free(functionNames);
    }
    printf("\n");
}