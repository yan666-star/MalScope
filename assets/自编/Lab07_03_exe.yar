import "pe"
rule Course_Lab07_03_exe {
    meta:
        sample = "Lab07-03.exe"
        description = "映射文件与替换库写入"
        ttp = "T1574.001"
    strings:
        $s0 = "kerne132.dll" ascii wide nocase
        $s1 = "Lab07-03.dll" ascii wide nocase
        $s2 = "MapViewOfFile" ascii wide nocase
        $s3 = "CreateFileMappingA" ascii wide nocase
        $s4 = "FindNextFileA" ascii wide nocase
    condition:
        uint16(0) == 0x5a4d and (4 of them)
}
