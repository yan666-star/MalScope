import "pe"
rule Course_5_BossDaMajor_exe {
    meta:
        sample = "5-BossDaMajor.exe"
        description = "实验一 PE 时间戳、节区与实验行为标记"
        ttp = "T1112"
    strings:
        $s0 = "mrsmajorlauncher.vbs" ascii wide nocase
        $s1 = "MrsMjrGui.exe" ascii wide nocase
        $s2 = "SkullIco.ico" ascii wide nocase
    condition:
        uint16(0) == 0x5a4d and ((2 of them) or (pe.timestamp == 1462347005 and pe.number_of_sections == 5 and for any s in pe.sections : (s.name == ".rsrc" and s.raw_data_size >= 1800KB and s.raw_data_size <= 2200KB)))
}
