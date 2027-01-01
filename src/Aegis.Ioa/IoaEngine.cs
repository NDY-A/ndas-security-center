using System.Text.RegularExpressions;
using Aegis.Core.Ioa;

namespace Aegis.Ioa;

public sealed record IoaHit(IoaRule Rule, BehaviorEvent Source, DateTimeOffset Timestamp, string Evidence);

public sealed class IoaEngine
{
    private sealed class SequencePending
    {
        public int NextStep;
        public DateTimeOffset Anchor;
        public TimeSpan Window;
    }

    private readonly object _lock = new();
    private IoaRuleSet _rules = IoaRuleSet.Empty;
    private Dictionary<int, List<IoaRule>> _byEvent = new();
    private readonly Dictionary<string, List<SequencePending>> _pending = new(StringComparer.Ordinal);
    private readonly Dictionary<string, Queue<DateTimeOffset>> _thresholdHits = new(StringComparer.Ordinal);
    private readonly Dictionary<string, DateTimeOffset> _cooldowns = new(StringComparer.Ordinal);
    private long _hitCount;

    public int RuleCount
    {
        get
        {
            lock (_lock)
            {
                return _rules.RuleCount;
            }
        }
    }

    public string Revision
    {
        get
        {
            lock (_lock)
            {
                return _rules.Revision;
            }
        }
    }

    public long HitCount => Interlocked.Read(ref _hitCount);

    public void UpdateRules(IoaRuleSet rules)
    {
        ArgumentNullException.ThrowIfNull(rules);
        lock (_lock)
        {
            if (string.Equals(_rules.Revision, rules.Revision, StringComparison.Ordinal) &&
                _rules.RuleCount == rules.RuleCount)
            {
                return;
            }

            _rules = rules;
            var index = new Dictionary<int, List<IoaRule>>();
            foreach (var rule in rules.Rules)
            {
                if (rule.Sequence is { } sequence)
                {
                    foreach (var eventId in sequence.Steps.Select(step => step.EventId).Distinct())
                    {
                        AddToIndex(index, eventId, rule);
                    }
                }
                else
                {
                    AddToIndex(index, rule.EventId, rule);
                }
            }

            _byEvent = index;
            _pending.Clear();
            _thresholdHits.Clear();
            _cooldowns.Clear();
        }
    }

    public IReadOnlyList<IoaHit> Evaluate(BehaviorEvent evt)
    {
        if (evt is null)
        {
            return Array.Empty<IoaHit>();
        }

        List<IoaHit>? hits = null;
        lock (_lock)
        {
            if (!_byEvent.TryGetValue(evt.EventId, out var rules) || rules.Count == 0)
            {
                return Array.Empty<IoaHit>();
            }

            PruneIfNeeded(evt.UtcTime);
            foreach (var rule in rules)
            {
                var hit = rule.Sequence is null ? EvaluateSingle(rule, evt) : EvaluateSequence(rule, evt);
                if (hit is not null)
                {
                    (hits ??= new List<IoaHit>()).Add(hit);
                }
            }
        }

        return hits ?? (IReadOnlyList<IoaHit>)Array.Empty<IoaHit>();
    }

    private IoaHit? EvaluateSingle(IoaRule rule, BehaviorEvent evt)
    {
        if (!Matches(evt, rule.Match, rule.Exclude))
        {
            return null;
        }

        if (rule.Threshold is { } threshold)
        {
            if (!evt.TryGetField(threshold.KeyField, out var correlation))
            {
                return null;
            }

            var stateKey = rule.Id + "\0" + correlation;
            if (!_thresholdHits.TryGetValue(stateKey, out var queue))
            {
                queue = new Queue<DateTimeOffset>();
                _thresholdHits[stateKey] = queue;
            }

            queue.Enqueue(evt.UtcTime);
            while (queue.Count > 0 && evt.UtcTime - queue.Peek() > threshold.Window)
            {
                queue.Dequeue();
            }

            if (queue.Count < threshold.MinMatches)
            {
                return null;
            }

            queue.Clear();
            return Fire(rule, evt, stateKey);
        }

        var key = evt.ProcessGuid.Length > 0 ? evt.ProcessGuid : evt.Image;
        return Fire(rule, evt, rule.Id + "\0" + key);
    }

    private IoaHit? EvaluateSequence(IoaRule rule, BehaviorEvent evt)
    {
        var sequence = rule.Sequence!;
        var steps = sequence.Steps;
        IoaHit? hit = null;

        for (var k = 0; k < steps.Count; k++)
        {
            var step = steps[k];
            if (step.EventId != evt.EventId || !Matches(evt, step.Match, step.Exclude))
            {
                continue;
            }

            if (!evt.TryGetField(step.KeyField, out var correlation))
            {
                continue;
            }

            if (k == 0)
            {
                if (!_pending.TryGetValue(correlation, out var created))
                {
                    created = new List<SequencePending>();
                    _pending[correlation] = created;
                }

                if (created.Count < 64)
                {
                    created.Add(new SequencePending
                    {
                        NextStep = 1,
                        Anchor = evt.UtcTime,
                        Window = sequence.Window
                    });
                }

                continue;
            }

            if (hit is not null || !_pending.TryGetValue(correlation, out var pending))
            {
                continue;
            }

            for (var i = 0; i < pending.Count; i++)
            {
                var entry = pending[i];
                if (entry.NextStep != k)
                {
                    continue;
                }

                if (evt.UtcTime < entry.Anchor || evt.UtcTime - entry.Anchor > entry.Window)
                {
                    pending.RemoveAt(i);
                    i--;
                    continue;
                }

                if (k == steps.Count - 1)
                {
                    pending.RemoveAt(i);
                    hit = Fire(rule, evt, rule.Id + "\0" + correlation);
                }
                else
                {
                    entry.NextStep = k + 1;
                }

                break;
            }
        }

        return hit;
    }

    private IoaHit? Fire(IoaRule rule, BehaviorEvent evt, string cooldownKey)
    {
        if (_cooldowns.TryGetValue(cooldownKey, out var until))
        {
            if (evt.UtcTime < until)
            {
                return null;
            }

            _cooldowns.Remove(cooldownKey);
        }

        _cooldowns[cooldownKey] = evt.UtcTime + rule.Cooldown;
        Interlocked.Increment(ref _hitCount);
        return new IoaHit(rule, evt, evt.UtcTime, evt.Summary);
    }

    private void PruneIfNeeded(DateTimeOffset now)
    {
        if (_pending.Count > 4096)
        {
            var stale = new List<string>();
            foreach (var pair in _pending)
            {
                pair.Value.RemoveAll(entry => now - entry.Anchor > TimeSpan.FromSeconds(3600));
                if (pair.Value.Count == 0)
                {
                    stale.Add(pair.Key);
                }
            }

            foreach (var key in stale)
            {
                _pending.Remove(key);
            }
        }

        if (_cooldowns.Count > 8192)
        {
            var stale = _cooldowns.Where(pair => pair.Value <= now).Select(pair => pair.Key).ToList();
            foreach (var key in stale)
            {
                _cooldowns.Remove(key);
            }
        }

        if (_thresholdHits.Count > 4096)
        {
            var stale = new List<string>();
            foreach (var pair in _thresholdHits)
            {
                while (pair.Value.Count > 0 && now - pair.Value.Peek() > TimeSpan.FromSeconds(3600))
                {
                    pair.Value.Dequeue();
                }

                if (pair.Value.Count == 0)
                {
                    stale.Add(pair.Key);
                }
            }

            foreach (var key in stale)
            {
                _thresholdHits.Remove(key);
            }
        }
    }

    private static void AddToIndex(Dictionary<int, List<IoaRule>> index, int eventId, IoaRule rule)
    {
        if (!index.TryGetValue(eventId, out var list))
        {
            list = new List<IoaRule>();
            index[eventId] = list;
        }

        if (!list.Contains(rule))
        {
            list.Add(rule);
        }
    }

    private static bool Matches(BehaviorEvent evt,
        IReadOnlyDictionary<string, Regex> match, IReadOnlyDictionary<string, Regex>? exclude)
    {
        foreach (var pair in match)
        {
            if (!evt.TryGetField(pair.Key, out var value) || !SafeIsMatch(pair.Value, value))
            {
                return false;
            }
        }

        if (exclude is not null)
        {
            foreach (var pair in exclude)
            {
                if (evt.TryGetField(pair.Key, out var value) && SafeIsMatch(pair.Value, value))
                {
                    return false;
                }
            }
        }

        return true;
    }

    private static bool SafeIsMatch(Regex regex, string value)
    {
        try
        {
            return regex.IsMatch(value);
        }
        catch (RegexMatchTimeoutException)
        {
            return false;
        }
    }
}
