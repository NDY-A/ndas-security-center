using Aegis.Core.Service;

namespace Aegis.Service;

/// <summary>
/// Ring0（内核驱动）通道占位接口。将来加载内核驱动时，由这里负责驱动装载 / 卸载 /
/// DeviceIoControl 通信（服务以 LocalSystem 运行，具备 CreateService / 加载驱动的条件）。
/// 本轮只留接口和状态占位，不触碰真实驱动。
/// </summary>
public interface IKernelBridge
{
    ServiceKernelStatus GetStatus();
}

/// <summary>默认实现：不支持内核通道。</summary>
public sealed class NullKernelBridge : IKernelBridge
{
    public ServiceKernelStatus GetStatus() => new()
    {
        Supported = false,
        State = KernelStates.Unsupported
    };
}
