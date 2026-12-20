namespace Aegis.ML;

/// <summary>
/// 双引擎 ML 包装：slot0 = NDAS 旧模型（113 维，原生侧取 2324 特征缓冲末尾的 legacy 块）；
/// slot1 = v4 新引擎（2324 维，读整个特征缓冲）。
/// </summary>
public static class MlEngine
{
    public const int SlotLegacy = 0;
    public const int SlotV4 = 1;

    private static readonly object Sync = new();
    private static bool _attempted;
    private static bool _available;
    private static string _status = "尚未初始化";
    private static string? _modelOverride;
    private static string? _v4ModelOverride;

    public static string Status
    {
        get
        {
            lock (Sync)
            {
                EnsureInitializedLocked();
                return _status;
            }
        }
    }

    public static bool IsAvailable
    {
        get
        {
            lock (Sync)
            {
                EnsureInitializedLocked();
                return _available;
            }
        }
    }

    public static string ModelVersion
    {
        get
        {
            lock (Sync)
            {
                EnsureInitializedLocked();
                return _available ? NativeMethods.ModelVersionSlot(SlotLegacy) : string.Empty;
            }
        }
    }

    public static string ModelVersionV4
    {
        get
        {
            lock (Sync)
            {
                EnsureInitializedLocked();
                return _available ? NativeMethods.ModelVersionSlot(SlotV4) : string.Empty;
            }
        }
    }

    /// <summary>
    /// Prefers a model shipped with the downloaded signature store; passing a
    /// missing path (or null) falls back to the models bundled with the app.
    /// Unloads the native models so the next score reloads the new ones.
    /// </summary>
    public static void SetModelPath(string? path) => SetModelPathCore(ref _modelOverride, path);

    public static void SetV4ModelPath(string? path) => SetModelPathCore(ref _v4ModelOverride, path);

    private static void SetModelPathCore(ref string? field, string? path)
    {
        lock (Sync)
        {
            var normalized = !string.IsNullOrWhiteSpace(path) && File.Exists(path) ? path : null;
            if (string.Equals(field, normalized, StringComparison.OrdinalIgnoreCase))
            {
                return;
            }

            field = normalized;
            if (_available)
            {
                try
                {
                    NativeMethods.AegisMlUnloadAllModels();
                }
                catch
                {
                    // Best-effort unload; initialization will reload the models.
                }
            }

            _available = false;
            _attempted = false;
            _status = "尚未初始化";
        }
    }

    /// <summary>双引擎评分：任一模型未加载时其概率为 -1。</summary>
    public static bool TryScoreBoth(string path, out float legacyProbability, out float v4Probability, out string? error)
    {
        legacyProbability = -1f;
        v4Probability = -1f;
        error = null;
        lock (Sync)
        {
            EnsureInitializedLocked();
            if (!_available)
            {
                error = _status;
                return false;
            }

            try
            {
                var rc = NativeMethods.AegisMlScoreFileBoth(path, out legacyProbability, out v4Probability);
                if (rc < 0)
                {
                    error = "ML 评分失败：" + NativeMethods.LastError();
                    return false;
                }

                return true;
            }
            catch (Exception exception) when (exception is DllNotFoundException or BadImageFormatException or EntryPointNotFoundException)
            {
                _available = false;
                _status = "原生组件不可用：" + exception.GetType().Name;
                error = _status;
                return false;
            }
        }
    }

    public static bool TryScore(string path, out float probability, out string? error)
    {
        probability = 0f;
        if (!TryScoreBoth(path, out var legacyProbability, out var v4Probability, out error))
        {
            return false;
        }

        probability = Math.Max(legacyProbability, v4Probability);
        return true;
    }

    private static void EnsureInitializedLocked()
    {
        if (_attempted)
        {
            return;
        }

        _attempted = true;
        try
        {
            var loaded = new List<string>();

            var legacyPath = ResolveModelPath();
            if (legacyPath is not null && NativeMethods.AegisMlLoadModelSlot(SlotLegacy, legacyPath) == 0)
            {
                loaded.Add("NDAS " + NativeMethods.ModelVersionSlot(SlotLegacy));
            }

            var v4Path = ResolveV4ModelPath();
            if (v4Path is not null && NativeMethods.AegisMlLoadModelSlot(SlotV4, v4Path) == 0)
            {
                loaded.Add("v4 " + NativeMethods.ModelVersionSlot(SlotV4));
            }

            if (loaded.Count == 0)
            {
                _status = "未找到模型文件（ML\\pe-ml.onnx / pe-ml-v4.onnx）";
                return;
            }

            _available = true;
            _status = "已加载 " + string.Join(" + ", loaded);
        }
        catch (Exception exception) when (exception is DllNotFoundException or BadImageFormatException or EntryPointNotFoundException)
        {
            _status = "原生组件不可用：" + exception.GetType().Name;
        }
        catch (Exception exception)
        {
            _status = "初始化异常：" + exception.Message;
        }
    }

    private static string? ResolveModelPath()
    {
        if (!string.IsNullOrWhiteSpace(_modelOverride) && File.Exists(_modelOverride))
        {
            return _modelOverride;
        }

        var baseDirectory = AppContext.BaseDirectory;
        string[] candidates =
        {
            Path.Combine(baseDirectory, "ML", "pe-ml.onnx"),
            Path.Combine(baseDirectory, "pe-ml.onnx"),
            Path.Combine(baseDirectory, "Models", "pe-ml.onnx")
        };
        foreach (var candidate in candidates)
        {
            if (File.Exists(candidate))
            {
                return candidate;
            }
        }

        var overridePath = Environment.GetEnvironmentVariable("NDAS_ML_MODEL");
        if (!string.IsNullOrWhiteSpace(overridePath) && File.Exists(overridePath))
        {
            return overridePath;
        }

        return null;
    }

    private static string? ResolveV4ModelPath()
    {
        if (!string.IsNullOrWhiteSpace(_v4ModelOverride) && File.Exists(_v4ModelOverride))
        {
            return _v4ModelOverride;
        }

        var baseDirectory = AppContext.BaseDirectory;
        string[] candidates =
        {
            Path.Combine(baseDirectory, "ML", "pe-ml-v4.onnx"),
            Path.Combine(baseDirectory, "pe-ml-v4.onnx"),
            Path.Combine(baseDirectory, "Models", "pe-ml-v4.onnx")
        };
        foreach (var candidate in candidates)
        {
            if (File.Exists(candidate))
            {
                return candidate;
            }
        }

        var overridePath = Environment.GetEnvironmentVariable("NDAS_ML_MODEL_V4");
        if (!string.IsNullOrWhiteSpace(overridePath) && File.Exists(overridePath))
        {
            return overridePath;
        }

        return null;
    }
}
