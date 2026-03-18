#include <Windows.h>
#include <memoryapi.h>
#include <stdio.h>

#include "utils.h"
#include "loader/pe_loader.h"
#include "parsers/pe_parser.h"
#include "parsers/pe_parser32.h"
#include "parsers/pe_parser64.h"

#pragma comment(lib, "onecore.lib")

int wmain(int argc, wchar_t** argv){

    // Variable set
    LPWSTR PeFilePath = NULL;
    HANDLE hPeFile;
    LPVOID pPeFileAddress = NULL;
    WORD arch = 0;

    // Flags indicating which options were passed by the user
    BOOL showHelpPanel = FALSE;
    BOOL showDosHeader = FALSE;
    BOOL showRichHeader = FALSE;
    BOOL showNtHeaders = FALSE;
    BOOL showSectionHeaders = FALSE;
    BOOL showImportTable = FALSE;
    BOOL showExportTable = FALSE;
    BOOL showBaseReloc = FALSE;

    // Ensure the program received more than two arguments
    if(argc < 2){
        helpPanel();
        return -1;
    }
    
    // Parameter parsing and logic
    for(int i = 1; i < argc; i++){

        // Verify if it is a parameter. If it is not, it means that it is the file path.
        if(argv[i][0] == L'-'){

            // Scan for known args.
            if(wcscmp(argv[i], L"-dh") == 0){
                showDosHeader = TRUE;
            } else if(wcscmp(argv[i], L"-rh") == 0){
                showRichHeader = TRUE;
            } else if(wcscmp(argv[i], L"-nh") == 0){
                showNtHeaders = TRUE;
            } else if(wcscmp(argv[i], L"-sh") == 0){
                showSectionHeaders = TRUE;
            } else if(wcscmp(argv[i], L"-it") == 0){
                showImportTable = TRUE;
            } else if(wcscmp(argv[i], L"-et") == 0){
                showExportTable = TRUE;
            } else if(wcscmp(argv[i], L"-br") == 0){
                showBaseReloc = TRUE;                
            } else if(wcscmp(argv[i], L"-h") == 0 || wcscmp(argv[i], L"--help") == 0){
                showHelpPanel = TRUE;
            } else {
                wprintf(L"[ERROR] Unknown specified argument '%ls'.\n", argv[i]);
                helpPanel();
                return -1;
            }
        } else {

            if(PeFilePath != NULL){
                wprintf(L"[ERROR] Specifying multiple PE files is not supported.\n");
                helpPanel();
                return -1;
            }
            PeFilePath = argv[i];
        }
    }

    // -h or --help
    if(showHelpPanel){
        helpPanel();
        return 0;
    }

    // Verify if the PE file has been provided
    if(PeFilePath == NULL){
        wprintf(L"[ERROR] The PE file has not been provided.\n");
        helpPanel();
        return -1;
    }

    // Obtain a single valid handle for the entire execution.
    hPeFile = GetFileHandle(PeFilePath);
    if(hPeFile == NULL){ return -1; }

    // Get the address of the mapped file
    pPeFileAddress = GetFileAddress(hPeFile);
    if(pPeFileAddress == NULL){ goto cleanup; }

    // Verify that it is a valid PE file
    if(!IsPEFile(pPeFileAddress)){ goto cleanup; }

    // Obtain the PE architecture (PE32 or PE32+)
    arch = GetPEArchitecture(pPeFileAddress);
    if(arch == 0){ goto cleanup; }

    BOOL isDefault = (!showDosHeader && !showRichHeader && !showNtHeaders && !showSectionHeaders && !showImportTable && !showExportTable && !showBaseReloc);

    // Execute common funcions (DOS, Rich, Sections)
    if (isDefault || showDosHeader)    ParseDosHeader(pPeFileAddress);
    if (isDefault || showRichHeader)   ParseRichHeader(pPeFileAddress);

    // Execute architecture-dependent functions (NT, Imports, Relocs)
    switch (arch) {
        case ARCH_32:
            if (isDefault || showNtHeaders)   ParseNtHeaders32(pPeFileAddress);
            if (isDefault || showImportTable) ParseImportTable32(pPeFileAddress);
            if (isDefault || showExportTable) ParseExportTable32(pPeFileAddress);
            if (showBaseReloc)                ParseBaseReloc32(pPeFileAddress);
            break;

        case ARCH_64:
            if (isDefault || showNtHeaders)   ParseNtHeaders64(pPeFileAddress);
            if (isDefault || showImportTable) ParseImportTable64(pPeFileAddress);
            if (isDefault || showExportTable) ParseExportTable64(pPeFileAddress);
            if (showBaseReloc)                ParseBaseReloc64(pPeFileAddress);
            break;
    }

    if (isDefault || showSectionHeaders) ParseSectionHeaders(pPeFileAddress);

    // Goto Clean-up
    cleanup:
        if (pPeFileAddress) {
        UnmapViewOfFile(pPeFileAddress);
        }

        if (hPeFile != NULL && hPeFile != INVALID_HANDLE_VALUE) {
            CloseHandle(hPeFile);
        }
        
        return (arch == 0) ? -1 : 0;
}