#include "pe_parser.h" 
#include <stdio.h>

VOID ParseDosHeader(LPVOID pFileAddress){
    PIMAGE_DOS_HEADER dosHeader = (PIMAGE_DOS_HEADER)pFileAddress;

    wprintf(L"\n[+] --- DOS Header (IMAGE_DOS_HEADER) ---\n");
    printf("\t+ e_magic\t: 0x%04X\n", dosHeader->e_magic);
    printf("\t+ e_lfanew\t: 0x%X\n", dosHeader->e_lfanew);
    wprintf(L"\n");
}

// ID Function mapping based on data from dishather/richprint and mirar
const wchar_t* GetRichIdDescription(WORD prodID, WORD buildID) {
    
    // Reconstruct the idVersion
    DWORD idVersion = ((DWORD)prodID << 16) | buildID;

    switch (idVersion) {
        case 0x00010000: return L"[---] Unmarked objects";
        case 0x00000000: return L"[---] Unmarked objects (old)";

        // VS2026 (v18.3.2 build 35725)
        case 0x01048b8d: return L"[ C ] VS2026 v18.3.2 build 35725";
        case 0x01038b8d: return L"[ASM] VS2026 v18.3.2 build 35725";
        case 0x01058b8d: return L"[C++] VS2026 v18.3.2 build 35725";
        case 0x00ff8b8d: return L"[RES] VS2026 v18.3.2 build 35725";
        case 0x01028b8d: return L"[LNK] VS2026 v18.3.2 build 35725";
        case 0x01008b8d: return L"[EXP] VS2026 v18.3.2 build 35725";
        case 0x01018b8d: return L"[IMP] VS2026 v18.3.2 build 35725";

        // VS2022 (v17.14.27 build 35223)
        case 0x01048997: return L"[ C ] VS2022 v17.14.27 build 35223";
        case 0x01038997: return L"[ASM] VS2022 v17.14.27 build 35223";
        case 0x01058997: return L"[C++] VS2022 v17.14.27 build 35223";
        case 0x00ff8997: return L"[RES] VS2022 v17.14.27 build 35223";
        case 0x01028997: return L"[LNK] VS2022 v17.14.27 build 35223";
        case 0x01008997: return L"[EXP] VS2022 v17.14.27 build 35223";
        case 0x01018997: return L"[IMP] VS2022 v17.14.27 build 35223";

        // VS2019 (v16.11.45 build 30159)
        case 0x010475cf: return L"[ C ] VS2019 v16.11.45 build 30159";
        case 0x010375cf: return L"[ASM] VS2019 v16.11.45 build 30159";
        case 0x010575cf: return L"[C++] VS2019 v16.11.45 build 30159";
        case 0x00ff75cf: return L"[RES] VS2019 v16.11.45 build 30159";
        case 0x010275cf: return L"[LNK] VS2019 v16.11.45 build 30159";
        case 0x010075cf: return L"[EXP] VS2019 v16.11.45 build 30159";
        case 0x010175cf: return L"[IMP] VS2019 v16.11.45 build 30159";
        
        // VS2019
        case 0x01046b74: return L"[ C ] VS2019 v16.0.0 build 27508";
        case 0x01036b74: return L"[ASM] VS2019 v16.0.0 build 27508";
        case 0x01056b74: return L"[C++] VS2019 v16.0.0 build 27508";
        case 0x00ff6b74: return L"[RES] VS2019 v16.0.0 build 27508";
        case 0x01026b74: return L"[LNK] VS2019 v16.0.0 build 27508";
        case 0x01006b74: return L"[EXP] VS2019 v16.0.0 build 27508";
        case 0x01016b74: return L"[IMP] VS2019 v16.0.0 build 27508";
        
        // VS2017
        case 0x010464ea: return L"[ C ] VS2017 v15.5.4 build 25834";
        case 0x010364ea: return L"[ASM] VS2017 v15.5.4 build 25834";
        case 0x010564ea: return L"[C++] VS2017 v15.5.4 build 25834";
        case 0x00ff64ea: return L"[RES] VS2017 v15.5.4 build 25834";
        case 0x010264ea: return L"[LNK] VS2017 v15.5.4 build 25834";
        case 0x010064ea: return L"[EXP] VS2017 v15.5.4 build 25834";
        case 0x010164ea: return L"[IMP] VS2017 v15.5.4 build 25834";
        
        // VS2015
        case 0x01045e97: return L"[ C ] VS2015 UPD3.1 build 24215";
        case 0x01055e97: return L"[C++] VS2015 UPD3.1 build 24215";
        case 0x01025e97: return L"[LNK] VS2015 UPD3.1 build 24215";
        case 0x01005e97: return L"[EXP] VS2015 UPD3.1 build 24215";
        case 0x01015e97: return L"[IMP] VS2015 UPD3.1 build 24215";
        case 0x01045e95: return L"[ C ] VS2015 UPD3 build 24213";
        case 0x01035e92: return L"[ASM] VS2015 UPD3 build 24210";
        case 0x01055e95: return L"[C++] VS2015 UPD3 build 24213";
        case 0x00ff5e92: return L"[RES] VS2015 UPD3 build 24210";
        case 0x01025e95: return L"[LNK] VS2015 UPD3 build 24213";
        case 0x01005e95: return L"[EXP] VS2015 UPD3 build 24213";
        case 0x01015e95: return L"[IMP] VS2015 UPD3 build 24213";
        case 0x01045d6e: return L"[ C ] VS2015 UPD2 build 23918";
        case 0x01035d6e: return L"[ASM] VS2015 UPD2 build 23918";
        case 0x01055d6e: return L"[C++] VS2015 UPD2 build 23918";
        case 0x00ff5d6e: return L"[RES] VS2015 UPD2 build 23918";
        case 0x01025d6e: return L"[LNK] VS2015 UPD2 build 23918";
        case 0x01005d6e: return L"[EXP] VS2015 UPD2 build 23918";
        case 0x01015d6e: return L"[IMP] VS2015 UPD2 build 23918";
        case 0x01045bd2: return L"[ C ] VS2015 UPD1 build 23506";
        case 0x01035bd2: return L"[ASM] VS2015 UPD1 build 23506";
        case 0x01055bd2: return L"[C++] VS2015 UPD1 build 23506";
        case 0x00ff5bd2: return L"[RES] VS2015 UPD1 build 23506";
        case 0x01025bd2: return L"[LNK] VS2015 UPD1 build 23506";
        case 0x01005bd2: return L"[EXP] VS2015 UPD1 build 23506";
        case 0x01015bd2: return L"[IMP] VS2015 UPD1 build 23506";
        case 0x010459f2: return L"[ C ] VS2015 build 23026";
        case 0x010359f2: return L"[ASM] VS2015 build 23026";
        case 0x010559f2: return L"[C++] VS2015 build 23026";
        case 0x00ff59f2: return L"[RES] VS2015 build 23026";
        case 0x010259f2: return L"[LNK] VS2015 build 23026";
        case 0x010059f2: return L"[EXP] VS2015 build 23026";
        case 0x010159f2: return L"[IMP] VS2015 build 23026";
        
        // VS2013
        case 0x00e09eb5: return L"[ C ] VS2013 UPD5 build 40629";
        case 0x00e19eb5: return L"[C++] VS2013 UPD5 build 40629";
        case 0x00de9eb5: return L"[LNK] VS2013 UPD5 build 40629";
        case 0x00dc9eb5: return L"[EXP] VS2013 UPD5 build 40629";
        case 0x00dd9eb5: return L"[IMP] VS2013 UPD5 build 40629";
        case 0x00df9eb5: return L"[ASM] VS2013 UPD5 build 40629";
        case 0x00e0797d: return L"[ C ] VS2013 UPD4 build 31101";
        case 0x00e1797d: return L"[C++] VS2013 UPD4 build 31101";
        case 0x00de797d: return L"[LNK] VS2013 UPD4 build 31101";
        case 0x00dc797d: return L"[EXP] VS2013 UPD4 build 31101";
        case 0x00dd797d: return L"[IMP] VS2013 UPD4 build 31101";
        case 0x00df797d: return L"[ASM] VS2013 UPD4 build 31101";
        case 0x00e07803: return L"[ C ] VS2013 UPD3 build 30723";
        case 0x00e17803: return L"[C++] VS2013 UPD3 build 30723";
        case 0x00de7803: return L"[LNK] VS2013 UPD3 build 30723";
        case 0x00dc7803: return L"[EXP] VS2013 UPD3 build 30723";
        case 0x00dd7803: return L"[IMP] VS2013 UPD3 build 30723";
        case 0x00df7803: return L"[ASM] VS2013 UPD3 build 30723";
        case 0x00e07725: return L"[ C ] VS2013 UPD2 build 30501";
        case 0x00e17725: return L"[C++] VS2013 UPD2 build 30501";
        case 0x00de7725: return L"[LNK] VS2013 UPD2 build 30501";
        case 0x00dc7725: return L"[EXP] VS2013 UPD2 build 30501";
        case 0x00dd7725: return L"[IMP] VS2013 UPD2 build 30501";
        case 0x00df7725: return L"[ASM] VS2013 UPD2 build 30501";
        case 0x00e0520d: return L"[ C ] VS2013 build 21005";
        case 0x00e1520d: return L"[C++] VS2013 build 21005";
        case 0x00db520d: return L"[RES] VS2013 build 21005";
        case 0x00de520d: return L"[LNK] VS2013 build 21005";
        case 0x00dc520d: return L"[EXP] VS2013 build 21005";
        case 0x00dd520d: return L"[IMP] VS2013 build 21005";
        case 0x00df520d: return L"[ASM] VS2013 build 21005";
        
        // VS2012
        case 0x00ceee66: return L"[ C ] VS2012 UPD4 build 61030";
        case 0x00cfee66: return L"[C++] VS2012 UPD4 build 61030";
        case 0x00cdee66: return L"[ASM] VS2012 UPD4 build 61030";
        case 0x00c9ee66: return L"[RES] VS2012 UPD4 build 61030";
        case 0x00ccee66: return L"[LNK] VS2012 UPD4 build 61030";
        case 0x00caee66: return L"[EXP] VS2012 UPD4 build 61030";
        case 0x00cbee66: return L"[IMP] VS2012 UPD4 build 61030";
        case 0x00ceecc2: return L"[ C ] VS2012 UPD3 build 60610";
        case 0x00cfecc2: return L"[C++] VS2012 UPD3 build 60610";
        case 0x00cdecc2: return L"[ASM] VS2012 UPD3 build 60610";
        case 0x00c9ecc2: return L"[RES] VS2012 UPD3 build 60610";
        case 0x00ccecc2: return L"[LNK] VS2012 UPD3 build 60610";
        case 0x00caecc2: return L"[EXP] VS2012 UPD3 build 60610";
        case 0x00cbecc2: return L"[IMP] VS2012 UPD3 build 60610";
        case 0x00ceeb9b: return L"[ C ] VS2012 UPD2 build 60315";
        case 0x00cfeb9b: return L"[C++] VS2012 UPD2 build 60315";
        case 0x00cdeb9b: return L"[ASM] VS2012 UPD2 build 60315";
        case 0x00c9eb9b: return L"[RES] VS2012 UPD2 build 60315";
        case 0x00cceb9b: return L"[LNK] VS2012 UPD2 build 60315";
        case 0x00caeb9b: return L"[EXP] VS2012 UPD2 build 60315";
        case 0x00cbeb9b: return L"[IMP] VS2012 UPD2 build 60315";
        case 0x00cec7a2: return L"[ C ] VS2012 UPD1 build 51106";
        case 0x00cfc7a2: return L"[C++] VS2012 UPD1 build 51106";
        case 0x00cdc7a2: return L"[ASM] VS2012 UPD1 build 51106";
        case 0x00c9c7a2: return L"[RES] VS2012 UPD1 build 51106";
        case 0x00ccc7a2: return L"[LNK] VS2012 UPD1 build 51106";
        case 0x00cac7a2: return L"[EXP] VS2012 UPD1 build 51106";
        case 0x00cbc7a2: return L"[IMP] VS2012 UPD1 build 51106";
        case 0x00cec627: return L"[ C ] VS2012 build 50727";
        case 0x00cfc627: return L"[C++] VS2012 build 50727";
        case 0x00c9c627: return L"[RES] VS2012 build 50727";
        case 0x00cdc627: return L"[ASM] VS2012 build 50727";
        case 0x00cac627: return L"[EXP] VS2012 build 50727";
        case 0x00cbc627: return L"[IMP] VS2012 build 50727";
        case 0x00ccc627: return L"[LNK] VS2012 build 50727";
        
        // VS2010
        case 0x00aa9d1b: return L"[ C ] VS2010 SP1 build 40219";
        case 0x00ab9d1b: return L"[C++] VS2010 SP1 build 40219";
        case 0x009d9d1b: return L"[LNK] VS2010 SP1 build 40219";
        case 0x009a9d1b: return L"[RES] VS2010 SP1 build 40219";
        case 0x009b9d1b: return L"[EXP] VS2010 SP1 build 40219";
        case 0x009c9d1b: return L"[IMP] VS2010 SP1 build 40219";
        case 0x009e9d1b: return L"[ASM] VS2010 SP1 build 40219";
        case 0x00aa766f: return L"[ C ] VS2010 build 30319";
        case 0x00ab766f: return L"[C++] VS2010 build 30319";
        case 0x009d766f: return L"[LNK] VS2010 build 30319";
        case 0x009a766f: return L"[RES] VS2010 build 30319";
        case 0x009b766f: return L"[EXP] VS2010 build 30319";
        case 0x009c766f: return L"[IMP] VS2010 build 30319";
        case 0x009e766f: return L"[ASM] VS2010 build 30319";
        
        // VS2008
        case 0x00837809: return L"[ C ] VS2008 SP1 build 30729";
        case 0x00847809: return L"[C++] VS2008 SP1 build 30729";
        case 0x00957809: return L"[ASM] VS2008 SP1 build 30729";
        case 0x00927809: return L"[EXP] VS2008 SP1 build 30729";
        case 0x00937809: return L"[IMP] VS2008 SP1 build 30729";
        case 0x00917809: return L"[LNK] VS2008 SP1 build 30729";
        case 0x0083521e: return L"[ C ] VS2008 build 21022";
        case 0x0084521e: return L"[C++] VS2008 build 21022";
        case 0x0091521e: return L"[LNK] VS2008 build 21022";
        case 0x0094521e: return L"[RES] VS2008 build 21022";
        case 0x0092521e: return L"[EXP] VS2008 build 21022";
        case 0x0093521e: return L"[IMP] VS2008 build 21022";
        case 0x0095521e: return L"[ASM] VS2008 build 21022";
        
        // VS2005
        case 0x006dc627: return L"[ C ] VS2005 build 50727";
        case 0x006ec627: return L"[C++] VS2005 build 50727";
        case 0x0078c627: return L"[LNK] VS2005 build 50727";
        case 0x007cc627: return L"[RES] VS2005 build 50727";
        case 0x007ac627: return L"[EXP] VS2005 build 50727";
        case 0x007bc627: return L"[IMP] VS2005 build 50727";
        case 0x007dc627: return L"[ASM] VS2005 build 50727";
        
        // VS2003 (.NET)
        case 0x005f178e: return L"[ C ] VS2003 (.NET) SP1 build 6030";
        case 0x0060178e: return L"[C++] VS2003 (.NET) SP1 build 6030";
        case 0x005a178e: return L"[LNK] VS2003 (.NET) SP1 build 6030";
        case 0x000f178e: return L"[ASM] VS2003 (.NET) SP1 build 6030";
        case 0x005c178e: return L"[EXP] VS2003 (.NET) SP1 build 6030";
        case 0x005d178e: return L"[IMP] VS2003 (.NET) SP1 build 6030";
        case 0x005f0c05: return L"[ C ] VS2003 (.NET) build 3077";
        case 0x00600c05: return L"[C++] VS2003 (.NET) build 3077";
        case 0x000f0c05: return L"[ASM] VS2003 (.NET) build 3077";
        case 0x005e0bec: return L"[RES] VS2003 (.NET) build 3052";
        case 0x005c0c05: return L"[EXP] VS2003 (.NET) build 3077";
        case 0x005d0c05: return L"[IMP] VS2003 (.NET) build 3077";
        case 0x005a0c05: return L"[LNK] VS2003 (.NET) build 3077";
        
        // VS2002 (.NET)
        case 0x001c24fa: return L"[ C ] VS2002 (.NET) build 9466";
        case 0x001d24fa: return L"[C++] VS2002 (.NET) build 9466";
        case 0x004024fa: return L"[ASM] VS2002 (.NET) build 9466";
        case 0x003d24fa: return L"[LNK] VS2002 (.NET) build 9466";
        case 0x004524fa: return L"[RES] VS2002 (.NET) build 9466";
        case 0x003f24fa: return L"[EXP] VS2002 (.NET) build 9466";
        case 0x001924fa: return L"[IMP] VS2002 (.NET) build 9466";
        
        // VS98 (6.0) / VC++ 6.0
        case 0x000a2636: return L"[ C ] VS98 (6.0) SP6 build 8804";
        case 0x000b2636: return L"[C++] VS98 (6.0) SP6 build 8804";
        case 0x00152306: return L"[ C ] VC++ 6.0 SP5 build 8804";
        case 0x00162306: return L"[C++] VC++ 6.0 SP5 build 8804";
        case 0x000420ff: return L"[LNK] VC++ 6.0 SP5 imp/exp build 8447";
        case 0x000606c7: return L"[RES] VS98 (6.0) SP6 cvtres build 1736";
        case 0x000a1fe8: return L"[ C ] VS98 (6.0) build 8168";
        case 0x000b1fe8: return L"[C++] VS98 (6.0) build 8168";
        case 0x000606b8: return L"[RES] VS98 (6.0) cvtres build 1720";
        case 0x00041fe8: return L"[LNK] VS98 (6.0) imp/exp build 8168";
        
        // VS97 (5.0)
        case 0x00060684: return L"[RES] VS97 (5.0) SP3 cvtres 5.00.1668";
        case 0x00021c87: return L"[IMP] VS97 (5.0) SP3 link 5.10.7303";
        
        // Generic fallback by tool type for unlisted versions
        default:
            switch (prodID) {
                case 0x0000: return L"[---] Unknown (Unknown Version)";
                case 0x0001: return L"[IMP] Import0 (Standard)";
                case 0x00FF: return L"[RES] Cvtres (Resources)";
                case 0x0100: return L"[EXP] Export (Unknown Version)";
                case 0x0101: return L"[IMP] Import (Unknown Version)";
                case 0x0102: return L"[LNK] Linker (Unknown Version)";
                case 0x0103: return L"[ASM] MASM (Unknown Version)";
                case 0x0104: return L"[ C ] C Compiler (Unknown Version)";
                case 0x0105: return L"[C++] C++ Compiler (Unknown Version)";
                case 0x0106: return L"[CIL] CVTCIL C (Unknown Version)";
                case 0x0107: return L"[CI+] CVTCIL C++ (Unknown Version)";
                case 0x0108: return L"[LTC] LTCG C (Unknown Version)";
                case 0x0109: return L"[LT+] LTCG C++ (Unknown Version)";
                case 0x010A: return L"[LTM] LTCG MSIL (Unknown Version)";
                case 0x010B: return L"[PGO] POGO I C (Unknown Version)";
                case 0x010C: return L"[PG+] POGO I C++ (Unknown Version)";
                case 0x010D: return L"[POC] POGO O C (Unknown Version)";
                case 0x010E: return L"[PO+] POGO O C++ (Unknown Version)";
                default:     return L"[???] Unknown Tool/Environment";
            }
    }
}

VOID ParseRichHeader(LPVOID pFileAddress){

    // Variable set
    PIMAGE_DOS_HEADER dosHeader = (PIMAGE_DOS_HEADER)pFileAddress;
    BYTE* baseAddr = (BYTE*)pFileAddress + sizeof(IMAGE_DOS_HEADER);
    BYTE* endAddr = (BYTE*)pFileAddress + dosHeader->e_lfanew;
    BYTE* richWord = NULL;
    DWORD xorKey = 0;
    BYTE* xorKeyBytes = NULL;
    SIZE_T xorKeyBytesSize;
    BYTE* dansWord = NULL;
    BYTE* data_buffer = NULL;
    SIZE_T data_buffer_size = 0;
    RICH_HEADER_INFO PEFILE_RICH_HEADER_INFO;
    
    // Scan memory for 'Rich' keyword signature
    for(int i = 0; (baseAddr + i) < (endAddr - 4); i++){
        DWORD chunk = *(DWORD*)(baseAddr + i);

        if(chunk == RICH_SIGNATURE_LE){
            richWord = (baseAddr + i);
            break;            
        }
    }

    if(richWord == NULL){
        wprintf(L"[INFO] 'Rich' keyword signature not found. The binary may not have the Rich Header present.\n");
        return;
    }

    // Get the XOR key
    xorKey = *(DWORD*)(richWord + XOR_KEY_OFFSET);

    // Decrypt and scan memory for 'DanS' keyword signature
    for(int i = 0; (richWord - i) > (baseAddr + 4); i++){
        DWORD decrypted_chunk = *(DWORD*)(richWord - i) ^ xorKey;

        if(decrypted_chunk == DANS_SIGNATURE_LE){
            dansWord = (richWord - i);
            break;
        }
    }

    if (dansWord == NULL) {
        wprintf(L"[INFO] 'DanS' keyword signature not found. Rich Header is manipulated/malfored.\n");
        return;
    }

    // Get Encrypted Data
    data_buffer_size = richWord - dansWord;
    data_buffer = (BYTE*)malloc(data_buffer_size);
    memcpy(data_buffer, dansWord, data_buffer_size);

    // Decrypt data
    xorKeyBytes = (BYTE*)&xorKey;
    xorKeyBytesSize = 4;

    for(int i = 0; i < data_buffer_size; i++){
        BYTE key_byte = xorKeyBytes[i % xorKeyBytesSize];
        data_buffer[i] ^= key_byte;
    }

    // Get Rich Header info
    PEFILE_RICH_HEADER_INFO.size = data_buffer_size;
    PEFILE_RICH_HEADER_INFO.ptrToBuffer = data_buffer;
    PEFILE_RICH_HEADER_INFO.entries = (data_buffer_size - PADDING_RICH_DATA_SIZE) / 8;

    // Print results to user while parsing at the same time
    wprintf(L"\n[+] --- RICH HEADER ---\n");
    wprintf(L"\t+ XOR Key: 0x%02X%02X%02X%02X\n", xorKeyBytes[0], xorKeyBytes[1], xorKeyBytes[2], xorKeyBytes[3]);
    wprintf(L"\t[i] Number of Entries: %d\n\n", PEFILE_RICH_HEADER_INFO.entries);

    wprintf(L" [Index]  [Product ID]  [Build ID]  [Count]   [Description]\n");
    wprintf(L" -------  ------------  ----------  -------   -------------\n");

    PRICH_HEADER_ENTRY pEntry = (PRICH_HEADER_ENTRY)(PEFILE_RICH_HEADER_INFO.ptrToBuffer + PADDING_RICH_DATA_SIZE);

    // Parse un-encrypted data
    for(int i = 0; i < PEFILE_RICH_HEADER_INFO.entries; i++){
        const wchar_t* envDescription = GetRichIdDescription(pEntry[i].prodID, pEntry[i].buildID);
        wprintf(L"  [%02u]      %-10u    %-8u    %-6u    %s\n", i, pEntry[i].prodID, pEntry[i].buildID, pEntry[i].useCount, envDescription);
    }

    // Clean up
    free(data_buffer);
}

VOID ParseSectionHeaders(LPVOID pFileAddress){
    
    PIMAGE_DOS_HEADER dosHeader = (PIMAGE_DOS_HEADER)pFileAddress;

    // Map NT headers using 32-bit template
    // Compatible with x86/x64 as Signature and FileHeader offsets are identical
    PIMAGE_NT_HEADERS32 ntHeaders = (PIMAGE_NT_HEADERS32)((BYTE*)pFileAddress + dosHeader->e_lfanew);

    // Calculate first section offset
    PIMAGE_SECTION_HEADER sectionHeaders = (PIMAGE_SECTION_HEADER)((BYTE*)ntHeaders + sizeof(ntHeaders->Signature) + sizeof(ntHeaders->FileHeader) + ntHeaders->FileHeader.SizeOfOptionalHeader);

    // Print section headers info
    wprintf(L"\n[+] --- Section Headers (IMAGE_SECTION_HEADER's) ---\n\n");

    for(int i = 0; i < ntHeaders->FileHeader.NumberOfSections; i++){
        printf("[i] %.8s\n", sectionHeaders[i].Name);
        printf("\t+ Virtual Address: %08X\n", sectionHeaders[i].VirtualAddress);
        printf("\t+ Virtual Size: %u bytes (0x%X)\n", sectionHeaders[i].Misc.VirtualSize, sectionHeaders[i].Misc.VirtualSize);
        printf("\t+ Pointer to Raw Data: %08X\n", sectionHeaders[i].PointerToRawData);
        printf("\t+ Raw Size: %u bytes (0x%X)\n", sectionHeaders[i].SizeOfRawData, sectionHeaders[i].SizeOfRawData);
        printf("\t+ Characteristics: 0x%X\n", sectionHeaders[i].Characteristics, sectionHeaders[i].Characteristics);
        printf("\n");
    }
}

DWORD RvaToRawOffset(DWORD rva, LPVOID pFileAddress){

    // Variable set
    DWORD raw_offset = 0;

    PIMAGE_DOS_HEADER dosHeader = (PIMAGE_DOS_HEADER)pFileAddress;

    // Map NT headers using 32-bit template
    // Compatible with x86/x64 as Signature and FileHeader offsets are identical
    PIMAGE_NT_HEADERS32 ntHeaders = (PIMAGE_NT_HEADERS32)((BYTE*)pFileAddress + dosHeader->e_lfanew);

    // Calculate first section offset
    PIMAGE_SECTION_HEADER sectionHeaders = (PIMAGE_SECTION_HEADER)((BYTE*)ntHeaders + sizeof(ntHeaders->Signature) + sizeof(ntHeaders->FileHeader) + ntHeaders->FileHeader.SizeOfOptionalHeader);

    // Determine which section the RVA belongs to
    for(int i = 0; i < ntHeaders->FileHeader.NumberOfSections; i++){
        if(sectionHeaders[i].VirtualAddress <= rva && rva < (sectionHeaders[i].VirtualAddress + sectionHeaders[i].Misc.VirtualSize)){         
            DWORD relative_offset = rva - sectionHeaders[i].VirtualAddress;
            raw_offset = relative_offset + sectionHeaders[i].PointerToRawData;
            return raw_offset;
        }
    }

    wprintf(L"[ERROR] No section was found for the specified RVA.\n");
    return INVALID_RAW_OFFSET_VALUE;
}

LPCSTR GetRelocTypeName(WORD type){
    switch (type) {
        case IMAGE_REL_BASED_ABSOLUTE: return "ABSOLUTE";
        case IMAGE_REL_BASED_HIGHLOW:  return "HIGHLOW (x86)";
        case IMAGE_REL_BASED_DIR64:    return "DIR64 (x64)";
        default: return "UNKNOWN";
    }
}