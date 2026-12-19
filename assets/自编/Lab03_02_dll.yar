import "pe"
rule Course_Lab03_02_dll {
    meta:
        sample = "Lab03-02.dll"
        description = "IPRIP 服务 DLL 注册"
        ttp = "T1543.003"
    strings:
        $s0 = "installA" ascii wide nocase
        $s1 = "serve.html" ascii wide nocase
        $s2 = "practicalmalwareanalysis.com" ascii wide nocase
        $s3 = "Windows XP 6.11" ascii wide nocase
        $s4 = "Y21k" ascii wide nocase
    condition:
        uint16(0) == 0x5a4d and (3 of them)
}
