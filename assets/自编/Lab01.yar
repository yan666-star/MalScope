/*
 * Lab01 恶意代码 YARA 检测规则集
 * 样本来源：PMA (Practical Malware Analysis) Lab01-01 ~ Lab01-04
 * 作者：安全实验
 * 说明：每条规则针对一个样本/家族，使用独特字符串 + PE 结构特征组合
 */

import "pe"

/* ---------------------------------------------------------------
 * 规则 1：Lab01-01.exe —— 文件映射 / 投递器
 * 特征：伪装 kerne132.dll（用数字 1 替换小写 l），
 *       加载 Lab01-01.dll，附带"即将销毁机器"警告字符串
 * --------------------------------------------------------------- */
rule PMA_Lab01_01_exe
{
    meta:
        description = "PMA Lab01-01.exe dropper: maps file, loads kerne132.dll (hijack)"
        sample      = "Lab01-01.exe"
        ttp         = "T1055.002 Process Injection / T1574 Hijack Execution Flow"
    strings:
        $warn   = "WARNING_THIS_WILL_DESTROY_YOUR_MACHINE" ascii fullword
        $fake   = "kerne132.dll"                        ascii
        $path   = "C:\\windows\\system32\\kerne132.dll" ascii nocase
        $dll    = "Lab01-01.dll"                        ascii
        $api1   = "CreateFileMappingA"                  ascii
        $api2   = "MapViewOfFile"                       ascii
        $api3   = "CopyFileA"                           ascii
    condition:
        uint16(0) == 0x5A4D and
        1 of ($warn, $fake, $path) and
        2 of ($dll, $api1, $api2, $api3)
}

/* ---------------------------------------------------------------
 * 规则 2：Lab01-01.dll —— 后门组件
 * 特征：硬编码 C2 IP 127.26.152.13，互斥量 SADFHUHF，
 *       导入 WS2_32.dll（Socket），CreateProcessA 拉起进程
 * --------------------------------------------------------------- */
rule PMA_Lab01_01_dll
{
    meta:
        description = "PMA Lab01-01.dll backdoor with hardcoded C2 127.26.152.13"
        sample      = "Lab01-01.dll"
        ttp         = "T1071 Application Layer Protocol / T1105 Ingress Tool Transfer"
    strings:
        $c2     = "127.26.152.13"       ascii
        $mutex  = "SADFHUHF"            ascii
        $hello  = "hello"               ascii
        $ws2    = "WS2_32.dll"          ascii nocase
        $cp     = "CreateProcessA"      ascii
        $sleep  = "Sleep"               ascii
    condition:
        uint16(0) == 0x5A4D and
        ( $c2 or $mutex ) and
        2 of ($ws2, $cp, $hello, $sleep)
}

/* ---------------------------------------------------------------
 * 规则 3：Lab01-02.exe —— UPX 加壳的服务木马
 * 特征：UPX0/UPX1/UPX2 节名，服务名 MalService，
 *       互斥量 sHGL345，被混淆的 URL "http://wwareanalysisbook.com"
 *       导入 WININET.dll + CreateServiceA
 * --------------------------------------------------------------- */
rule PMA_Lab01_02_upx_service
{
    meta:
        description = "PMA Lab01-02.exe UPX-packed service malware (MalService)"
        sample      = "Lab01-02.exe"
        ttp         = "T1543.003 Windows Service / T1027 Obfuscation"
    strings:
        $svc    = "MalService"          ascii
        $mu     = "sHGL345"             ascii
        $u1     = "http://w"             ascii
        $u2     = "warean"               ascii
        $u3     = "ysisbook.co"          ascii
        $inet   = "WININET.dll"          ascii nocase
        $csv    = "CreateServiceA"       ascii
        $io     = "InternetOpenA"        ascii
    condition:
        uint16(0) == 0x5A4D and
        pe.number_of_sections == 3 and
        pe.sections[0].name contains "UPX" and
        pe.sections[1].name contains "UPX" and
        pe.sections[2].name contains "UPX" and
        2 of ($svc, $mu, $u1, $u2, $u3, $inet, $csv, $io)
}

/* ---------------------------------------------------------------
 * 规则 4：Lab01-03.exe —— 自定义加壳
 * 特征：节名为 "t"/"ta"/"a"（非常短、非标准），
 *       原始文件 ~4.7KB，仅导入 LoadLibraryA / GetProcAddress，
 *       最后一节高熵（>7.0），是典型自解压壳
 * --------------------------------------------------------------- */
rule PMA_Lab01_03_custom_packed
{
    meta:
        description = "PMA Lab01-03.exe custom-packed with obfuscated import table"
        sample      = "Lab01-03.exe"
        ttp         = "T1027 Obfuscated Files or Information"
    strings:
        // 自解压壳中被单字节异或混淆的导入表残留
        $o1 = "ole32.vd"       ascii
        $o2 = "OLEAUTLA"       ascii
        $o3 = "IMSVCRTT\"b"    ascii
        $o4 = "_getmas"        ascii
        $o5 = "P2r3Us"         ascii
        $ll = "LoadLibraryA"   ascii
        $gpa = "GetProcAddress" ascii
    condition:
        uint16(0) == 0x5A4D and
        filesize < 8KB and
        pe.number_of_sections == 3 and
        2 of ($o1,$o2,$o3,$o4,$o5) and
        $ll and $gpa
}

/* ---------------------------------------------------------------
 * 规则 5：Lab01-04.exe —— 进程注入 + 资源中嵌 PE
 * 特征：向 winlogon.exe 注入，申请 SeDebugPrivilege，
 *       通过 URLDownloadToFileA 下载，持久化到
 *       \system32\wupdmgr.exe / \winup.exe，.rsrc 内嵌入第二个 PE
 * --------------------------------------------------------------- */
rule PMA_Lab01_04_injector
{
    meta:
        description = "PMA Lab01-04.exe winlogon injector with embedded PE resource"
        sample      = "Lab01-04.exe"
        ttp         = "T1055 Process Injection / T1105 Ingress Tool Transfer / T1547 Boot Autostart"
    strings:
        $wl    = "winlogon.exe"           ascii nocase
        $sdp   = "SeDebugPrivilege"       ascii
        $sfc   = "sfc_os.dll"             ascii
        $wp    = "\\system32\\wupdmgr.exe" ascii nocase
        $wu    = "\\winup.exe"            ascii
        $udt   = "URLDownloadToFileA"     ascii
        $psapi = "psapi.dll"              ascii nocase
        $crt   = "CreateRemoteThread"     ascii
        $op    = "OpenProcess"            ascii
        $res1  = "SizeofResource"        ascii
        $res2  = "LoadResource"           ascii
    condition:
        uint16(0) == 0x5A4D and
        2 of ($wl, $sdp, $sfc, $wp, $wu) and
        2 of ($udt, $psapi, $crt, $op, $res1, $res2)
}

/* ---------------------------------------------------------------
 * 规则 6：Lab01 家族聚合规则（用于批量命中时打标签）
 * --------------------------------------------------------------- */
rule PMA_Lab01_FAMILY
{
    meta:
        description = "Aggregate tag for Practical Malware Analysis Lab01 samples"
    condition:
        PMA_Lab01_01_exe or PMA_Lab01_01_dll or PMA_Lab01_02_upx_service or
        PMA_Lab01_03_custom_packed or PMA_Lab01_04_injector
}
