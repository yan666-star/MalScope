import "pe"
rule Course_3_BUG32_exe {
    meta:
        sample = "3-BUG32.exe"
        description = "实验一 PE 时间戳、节区与实验行为标记"
        ttp = "T1112"
    strings:
        $s0 = "\\BUG32\\" ascii wide nocase
        $s1 = "whitescr.png" ascii wide nocase
        $s2 = "jaq.vbs" ascii wide nocase
    condition:
        uint16(0) == 0x5a4d and ((2 of them) or (pe.timestamp == 1462347005 and pe.number_of_sections == 5 and for any s in pe.sections : (s.name == ".rsrc" and s.raw_data_size >= 2900KB and s.raw_data_size <= 3450KB)))
}
