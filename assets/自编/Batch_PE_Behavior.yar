import "pe"

rule MS_Behavior_RemoteMemory_Thread : behavior injection
{
    meta:
        author = "MalScope Lab"
        behavior = "跨进程内存写入与远程线程"
        description = "远程内存操作及线程创建接口，同时包含注入诊断文本或一组游戏进程目标。分析工具也可能具备这些特征。"
        ttp = "T1055"
    strings:
        $write = "WriteProcessMemory" ascii fullword
        $thread = "CreateRemoteThread" ascii fullword
        $diag1 = "CreateRemoteThread injection" ascii wide
        $diag2 = "DLL to inject" ascii wide
        $diag3 = "Error injecting remote thread" ascii wide
        $game1 = "DuelPoker.exe" ascii wide nocase
        $game2 = "LASPOKER.exe" ascii wide nocase
        $game3 = "Newbadugi.exe" ascii wide nocase
        $game4 = "Baduki.exe" ascii wide nocase
    condition:
        pe.is_pe and $write and $thread and (2 of ($diag*) or 3 of ($game*)) and
        pe.imports("kernel32.dll","CreateToolhelp32Snapshot") and
        pe.imports("kernel32.dll","OpenProcess") and pe.imports("kernel32.dll","VirtualAllocEx") and
        pe.imports("kernel32.dll","WriteProcessMemory") and pe.imports("kernel32.dll","CreateRemoteThread")
}

rule MS_Behavior_RemoteWrite_Target : behavior injection
{
    meta:
        author = "MalScope Lab"
        behavior = "敏感进程注入相关标识"
        description = "远程内存操作接口与注入诊断文本、目标进程名同时出现。不能据此推断注入成功。"
        ttp = "T1055"
    strings:
        $target = "lsass.exe" ascii wide nocase
        $msg1 = "Writing shellcode to process" ascii wide
        $msg2 = "RemoteThreadInjector" ascii wide
        $msg3 = "Process Injection" ascii wide
    condition:
        pe.is_pe and $target and 2 of ($msg*) and pe.imports("kernel32.dll","VirtualAllocEx") and
        pe.imports("kernel32.dll","WriteProcessMemory") and pe.imports("kernel32.dll","OpenProcess")
}

rule MS_Behavior_XLL_RemoteFetch : behavior downloader
{
    meta:
        author = "MalScope Lab"
        behavior = "Excel 加载项下载与启动特征"
        description = "XLL 自动入口与网络文件下载、Shell 启动接口及外部加载器标识同时出现。"
        ttp = "T1137.006 T1105"
    strings:
        $auto = "xlAutoOpen" ascii
        $runner = "rundll32.exe" ascii wide nocase
        $download = "URLDownloadToFile" ascii
    condition:
        pe.is_pe and pe.is_dll() and all of them and
        pe.imports("urlmon.dll", "URLDownloadToFileW") and pe.imports("shell32.dll","ShellExecuteExW")
}

rule MS_Behavior_RunKey_P2P_Lures : behavior persistence
{
    meta:
        author = "MalScope Lab"
        behavior = "自启动、策略限制与共享目录诱饵"
        description = "自启动项、限制注册表工具的策略、共享软件路径及多条诱饵名与复制和注册表写入接口共现。"
        ttp = "T1547.001 T1112"
    strings:
        $run = "\\Windows\\CurrentVersion\\Run" ascii wide nocase
        $policy = "DisableRegistryTools" ascii wide
        $share = "Software\\eMule" ascii wide nocase
        $lure1 = "crack.exe" ascii wide nocase
        $lure2 = "keygen" ascii wide nocase
        $lure3 = "crack+serial" ascii wide nocase
    condition:
        pe.is_pe and $run and $policy and $share and 2 of ($lure*) and
        pe.imports("advapi32.dll","RegSetValueExA") and pe.imports("kernel32.dll","CopyFileA")
}

rule MS_Behavior_Loader_TokenContext : behavior token
{
    meta:
        author = "MalScope Lab"
        behavior = "令牌复制与跨用户进程启动"
        description = "加载器调试标识、敏感进程名、令牌复制、会话枚举与按用户启动接口组合。"
        ttp = "T1134"
    strings:
        $loader = "LoaderRepacker.pdb" ascii wide nocase
        $target = "lsass.exe" ascii wide nocase
    condition:
        pe.is_pe and all of them and pe.imports("advapi32.dll","DuplicateTokenEx") and
        pe.imports("advapi32.dll","CreateProcessAsUserW") and pe.imports("wtsapi32.dll","WTSEnumerateProcessesW")
}
