import "pe"
import "math"

// Static clusters observed on the development partition. Cluster names are
// local descriptors, not vendor family identifications.
rule MS_Cluster_DualRData_Service : cluster service
{
    meta:
        author = "MalScope Lab"
        cluster = "DualRData-Service"
        behavior = "服务配置与高熵载荷结构"
        description = "连续同名节只有首个可执行，另含大块高熵数据、服务管理和文件替换接口。"
        ttp = "T1543.003"
    strings:
        $service = "ChangeServiceConfigW" ascii fullword
        $replace = "MoveFileExW" ascii fullword
    condition:
        pe.is_pe and pe.machine == pe.MACHINE_I386 and pe.number_of_sections >= 5 and
        pe.sections[1].name == ".rdata" and pe.sections[2].name == ".rdata" and
        pe.sections[1].characteristics & pe.SECTION_MEM_EXECUTE != 0 and
        pe.sections[2].characteristics & pe.SECTION_MEM_EXECUTE == 0 and
        pe.sections[3].name == ".data" and pe.sections[3].raw_data_size >= 524288 and pe.sections[3].raw_data_size <= 8388608 and
        all of them and pe.imports("advapi32.dll","CreateServiceW") and
        pe.imports("advapi32.dll","StartServiceW") and pe.imports("advapi32.dll","CryptAcquireContextW") and
        math.entropy(pe.sections[3].raw_data_offset,pe.sections[3].raw_data_size) > 7.85
}

rule MS_Cluster_VB6_KawaiiUnicorn : cluster vb6
{
    meta:
        author = "MalScope Lab"
        cluster = "VB6-KawaiiUnicorn"
        behavior = "VB6 内嵌标识与附加数据"
        description = "内部程序标识、VB6 调用接口和节后附加数据同时出现。名称只作样本簇标识。"
    strings:
        $project = "Kawaii-Unicorn.exe" ascii wide nocase
        $vb = "VB5!" ascii
        $event = "EVENT_SINK_QueryInterface" ascii
    condition:
        pe.is_pe and pe.machine == pe.MACHINE_I386 and all of them and
        pe.imports("msvbvm60.dll","DllFunctionCall") and pe.overlay.size >= 1024
}

rule MS_Cluster_MutexCopy_EncodedConfig : cluster persistence
{
    meta:
        author = "MalScope Lab"
        cluster = "MutexCopy-HexConfig"
        behavior = "进程枚举、自复制与注册表写入特征"
        description = "多个同源编码常量同时伴随互斥体检查、进程枚举、复制和注册表写入接口。"
        ttp = "T1057 T1112"
    strings:
        $config_a = "200E5812050152165B451D0C6C2C" ascii
        $config_b = "1A0E43171B07540A2A682E2521734F" ascii
        $config_c = "152773233A3D6D34270E2031292C4F" ascii
    condition:
        pe.is_pe and 2 of ($config_*) and
        pe.imports("kernel32.dll","OpenMutexA") and pe.imports("kernel32.dll","Process32Next") and
        pe.imports("kernel32.dll","CopyFileA") and pe.imports("advapi32.dll","RegSetValueExA")
}

rule MS_Cluster_PaddingXX_RWX : cluster packed
{
    meta:
        author = "MalScope Lab"
        cluster = "PaddingXX-RWX"
        behavior = "无导入表与异常可写代码节"
        description = "重复的特殊填充串、无导入项、可写可执行代码节和高熵只读数据共同出现。"
        ttp = "T1027"
    strings:
        $pad = "PADDINGXXPADDINGPADDINGXXPADDING" ascii
    condition:
        pe.is_pe and $pad and pe.number_of_imports == 0 and pe.number_of_sections >= 4 and
        pe.sections[0].name == ".text" and pe.sections[0].characteristics & pe.SECTION_MEM_WRITE != 0 and
        pe.sections[0].characteristics & pe.SECTION_MEM_EXECUTE != 0 and
        pe.sections[2].name == ".rdata" and pe.sections[2].raw_data_size >= 4096 and pe.sections[2].raw_data_size <= 1048576 and
        math.entropy(pe.sections[2].raw_data_offset,pe.sections[2].raw_data_size) > 7.0
}

rule MS_Cluster_Links_Updater : cluster downloader
{
    meta:
        author = "MalScope Lab"
        cluster = "Links-Updater"
        behavior = "网络下载与启动特征"
        description = "更新器标记、非典型链接节和解压标识与网络读取及启动接口吻合。"
        ttp = "T1105"
    strings:
        $update = "Updates downloader" ascii wide
        $unpack = "RtlDecompressBuffer" ascii
        $exe = "budha.exe" ascii wide nocase
    condition:
        pe.is_pe and 2 of them and defined pe.section_index(".links") and
        pe.imports("wininet.dll","InternetReadFile") and pe.imports("shell32.dll","ShellExecuteW")
}
