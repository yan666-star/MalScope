import "pe"
rule Course_Lab03_04_exe {
    meta:
        sample = "Lab03-04.exe"
        description = "命令解释器删除实验文件"
        ttp = "T1070.004"
    strings:
        $s0 = "practicalmalwareanalysis.com" ascii wide nocase
        $s1 = "DOWNLOAD" ascii wide nocase
        $s2 = "UPLOAD" ascii wide nocase
        $s3 = "SLEEP" ascii wide nocase
        $s4 = ">> NUL" ascii wide nocase
        $s5 = "HTTP/1.0" ascii wide nocase
    condition:
        uint16(0) == 0x5a4d and (4 of them)
}
