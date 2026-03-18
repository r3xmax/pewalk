#include "pe_loader.h"
#include <stdio.h>

HANDLE GetFileHandle(LPWSTR PeFilePath){
    HANDLE hFile = CreateFileW(PeFilePath, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if(hFile == INVALID_HANDLE_VALUE){
        wprintf(L"[ERROR] File access error. Code: %lu", GetLastError());
        return NULL;
    }
    return hFile;
}

LPVOID GetFileAddress(HANDLE hPeFile){
    
    // Variable set
    HANDLE hMap;
    LPVOID pFileAddress;

    hMap = CreateFileMappingW(hPeFile, NULL, PAGE_READONLY, 0, 0, NULL);
    if(hMap == NULL){
        wprintf(L"[ERROR] Error creating the file mapping object. Detailed error: %lu", GetLastError());
        return NULL;
    }

    pFileAddress = MapViewOfFile(hMap, FILE_MAP_READ, 0, 0, 0);
    if(pFileAddress == NULL){
        wprintf(L"[ERROR] Error accessing the file. Detailed error: %lu", GetLastError());
        return NULL;
    }

    // The file mapping object is not necessary after mapping the file.
    CloseHandle(hMap);

    return pFileAddress;
}

BOOL IsPEFile(LPVOID pFileAddress){
    PIMAGE_DOS_HEADER dosHeader = (PIMAGE_DOS_HEADER)pFileAddress;

    // Check if the first two bytes are 0x5A4D.
    if(dosHeader->e_magic == 0x5A4D){
        return TRUE;
    }
    
    wprintf(L"[ERROR] Invalid magic number. Is it a PE file?\n");
    return FALSE;
}

WORD GetPEArchitecture(LPVOID pFileAddress){
    PIMAGE_DOS_HEADER dosHeader = (PIMAGE_DOS_HEADER)pFileAddress;
    PIMAGE_NT_HEADERS ntHeaders = (PIMAGE_NT_HEADERS)((BYTE*)pFileAddress + dosHeader->e_lfanew);

    // 0x10B -> PE32 (x86)
    if(ntHeaders->OptionalHeader.Magic == ARCH_32){
        return ARCH_32;
    }

    // 0x20B -> PE32+ (x64)
    if(ntHeaders->OptionalHeader.Magic == ARCH_64){
        return ARCH_64;
    }

    wprintf(L"[ERROR] Unknown architecture or not supported.\n");
    return 0;
}