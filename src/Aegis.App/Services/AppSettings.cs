using Aegis.Core.Models;

namespace Aegis.App.Services;

/// <summary>旧版设置文件里的 theme 字段取值（0=跟随系统，1=浅色，2=深色，3=Windows Defender），仅用于迁移。</summary>
public enum AppThemePreference
{
    System,
    Light,
    Dark,
    Defender
}

/// <summary>界面主题（调色板）。</summary>
public enum AppThemeStyle
{
    Ndas,
    Defender
}

/// <summary>黑暗/明亮模式。</summary>
public enum AppColorMode
{
    System,
    Light,
    Dark
}

public sealed class AppSettings
{
    public bool CloudEnabled { get; set; }
    public string CloudEndpoint { get; set; } = string.Empty;
    public CloudQueryPolicy CloudPolicy { get; set; } = CloudQueryPolicy.SuspiciousOnly;
    public bool AgentApiEnabled { get; set; } = true;
    public int AgentApiPort { get; set; } = 17_483;
    public bool AutoUpdateEnabled { get; set; } = true;
    public bool HipsEnabled { get; set; } = true;
    public bool HipsBlockCritical { get; set; }
    public bool RealtimeProtectionEnabled { get; set; } = true;
    public bool RealtimeScanActiveProcesses { get; set; } = true;
    public bool RealtimeBlockInjection { get; set; } = true;
    public bool RealtimeBlockRegistry { get; set; } = true;
    public bool IdleScanEnabled { get; set; } = true;
    public int IdleScanIdleMinutes { get; set; } = 10;
    public bool ContinuousScanEnabled { get; set; } = true;
    public int ContinuousScanCpuPercent { get; set; } = 12;
    public bool AutoTerminateProcesses { get; set; }
    public bool AutoDeleteMaliciousP7b { get; set; }
    public bool FirewallAutoBlockEnabled { get; set; }
    public bool SandboxEnabled { get; set; } = true;
    public bool SandboxAutoRemediate { get; set; } = true;
    public int SandboxMaxRunSeconds { get; set; } = 60;
    public bool ExtendedRuleEngineIIEnabled { get; set; }
    public bool IoaEnabled { get; set; } = true;
    public bool IoaAutoTerminateCritical { get; set; } = true;
    public bool AgentModeEnabled { get; set; } = true;
    public string InvestigationRemediateMode { get; set; } = "auto";
    public bool NotificationsEnabled { get; set; } = true;
    public bool AutoStartEnabled { get; set; }
    public AppThemeStyle ThemeStyle { get; set; } = AppThemeStyle.Ndas;
    public AppColorMode ColorMode { get; set; } = AppColorMode.System;

    /// <summary>旧版 theme 字段，加载时迁移到 ThemeStyle/ColorMode 后清空。</summary>
    public AppThemePreference? Theme { get; set; }

    public long MaxFileSizeBytes { get; set; } = 2L * 1024 * 1024 * 1024;
    public bool UseDefaultExclusions { get; set; } = true;
    public List<string> Exclusions { get; set; } = new();
    public List<string> AllowedHashes { get; set; } = new();
}
