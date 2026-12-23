/*
    Community Offensive Tooling & Shellcode Rules
    Covers Metasploit, msfvenom templates, Cobalt Strike, generic shellcode stagers
*/

rule MSF_Payload_Template_Marker {
    meta:
        description = "Detects generic msfvenom generated executable template marker"
        author = "Community Threat Intel"
        score = 90
        category = "MALWARE"
    strings:
        $payload_tag = "PAYLOAD:" ascii fullword
    condition:
        uint16(0) == 0x5a4d and $payload_tag
}

rule MSF_x64_BlockAPI_Stager {
    meta:
        description = "Detects Metasploit x64 block_api shellcode stager"
        author = "Community Threat Intel"
        score = 95
        category = "MALWARE"
    strings:
        // cld; and rsp, -0x10; call ...; push reg; mov rdx, gs:[60h]; mov rdx, [rdx+18h]; mov rdx, [rdx+20h]
        $block_api_x64 = { fc 48 83 e4 f0 e8 ?? ?? ?? ?? 41 51 41 50 52 51 56 48 31 d2 65 48 8b 52 60 48 8b 52 18 48 8b 52 20 }
        $ror13_hash_loop = { 41 b9 ?? ?? ?? ?? 48 0f b7 4a ?? 48 31 c0 ac 3c 61 7c 02 2c 20 41 c1 c9 0d 41 01 c1 }
    condition:
        uint16(0) == 0x5a4d and any of them
}

rule MSF_x86_BlockAPI_Stager {
    meta:
        description = "Detects Metasploit x86 block_api shellcode stager"
        author = "Community Threat Intel"
        score = 95
        category = "MALWARE"
    strings:
        // cld; call ...; push reg; mov edx, fs:[30h]; mov edx, [edx+0ch]; mov edx, [edx+14h]
        $block_api_x86 = { fc e8 ?? ?? ?? ?? ( 60 | 55 | 56 | 57 ) 89 e5 31 c0 64 8b 50 30 8b 52 0c 8b 52 14 }
    condition:
        uint16(0) == 0x5a4d and $block_api_x86
}

rule Generic_PE_Shellcode_Loader {
    meta:
        description = "Detects small PE loader allocating executable memory and jumping to shellcode"
        author = "Community Threat Intel"
        score = 80
        category = "SUSPICIOUS"
    strings:
        // mov r8d, 40h (PAGE_EXECUTE_READWRITE); mov edx, 1000h (MEM_COMMIT)
        $vp_call_x64 = { 41 b8 40 00 00 00 ba 00 10 00 00 }
    condition:
        uint16(0) == 0x5a4d and filesize < 50KB and $vp_call_x64
}
