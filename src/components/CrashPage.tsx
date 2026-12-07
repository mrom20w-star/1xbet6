import React, { useCallback, useEffect, useRef, useState } from 'react';
import { ArrowRight, History, Plus, User, X } from 'lucide-react';
import { ref, set } from 'firebase/database';
import crashPlaneImg from '../assets/images/crash-plane.png';
import { useApp } from '../context/AppContext';
import { formatMoney } from '../data/platformData';
import { generateCrashPoint, generateSimulatedBets, MAX_CRASH_POINT } from '../data/mockRounds';
import { rtdb } from '../lib/firebase';
import { playClickSound, playLoseSound, playWinSound } from '../utils/sound';
import { sealVault, unsealVault } from '../utils/secureVault';
import { SiteLogo } from './SiteLogo';

type CrashPhase = 'betting' | 'flight' | 'crashed';

interface SlotActiveBet {
  stake: number;
  autoCashout: number | null;
  cashedOutAt: number | null;
  winAmount: number;
}

interface SimBetDisplay {
  id: string;
  userId: string;
  stake: number;
  targetCashout: number;
  cashedOutAt: number | null;
  winAmount: number;
  status: 'active' | 'cashed_out' | 'lost';
}

interface HistoryEntry {
  id: string;
  roundNumber: number;
  crash_multiplier: number;
}

const PRESET_STAKES = [10, 50, 100, 500, 1000, 5000] as const;
const WAITING_DURATION_MS = 7000;
const CRASH_PAUSE_MS = 2600;
const GROWTH_RATE_PER_MS = 0.000052;
const GLOBAL_EPOCH_MS = Date.UTC(2026, 10, 15, 0, 0, 0);

const PUFF_PARTICLES = [
  { s: 34, x: -26, y: -20, c: 'rgba(150,120,110,0.85)', d: 0 },
  { s: 30, x: 20, y: -26, c: 'rgba(170,140,125,0.8)', d: 60 },
  { s: 26, x: -6, y: -34, c: 'rgba(190,160,140,0.75)', d: 120 },
  { s: 28, x: 28, y: 6, c: 'rgba(140,110,100,0.8)', d: 90 },
  { s: 24, x: -30, y: 8, c: 'rgba(160,130,115,0.8)', d: 150 },
  { s: 22, x: 4, y: 18, c: 'rgba(200,170,90,0.7)', d: 40 },
  { s: 18, x: 12, y: -6, c: 'rgba(230,190,80,0.8)', d: 0 },
] as const;

function multiplierAtFlightMs(elapsedMs: number): number {
  if (!Number.isFinite(elapsedMs) || elapsedMs <= 0) return 1.0;
  return Math.max(1, Math.exp(GROWTH_RATE_PER_MS * elapsedMs));
}

function flightMsForMultiplier(mult: number): number {
  if (!Number.isFinite(mult) || mult <= 1) return 0;
  return Math.log(mult) / GROWTH_RATE_PER_MS;
}

function maskAccountLabel(value: string, fallbackSeed?: string | number): string {
  let digits = String(value ?? '').replace(/\D/g, '');
  if (!digits && fallbackSeed !== undefined) {
    const str = String(fallbackSeed);
    let hash = 0;
    for (let i = 0; i < str.length; i++) {
      hash = (hash << 5) - hash + str.charCodeAt(i);
      hash |= 0;
    }
    digits = String(Math.abs(hash) % 100).padStart(2, '0');
  }
  return digits ? `${'*'.repeat(9)}${digits.slice(-2)}` : '—';
}

function syncCrashLiveRtdb(payload: {
  roundNumber: number;
  phase: CrashPhase;
  crashPoint: number;
  countdownSeconds: number;
  startedAt: number;
}) {
  const mappedPhase = payload.phase === 'betting' ? 'waiting' : payload.phase;
  set(ref(rtdb, 'crash_live/current'), {
    roundNumber: payload.roundNumber,
    phase: mappedPhase,
    crashPoint: payload.crashPoint,
    countdownSeconds: payload.countdownSeconds,
    startedAt: payload.startedAt,
    updatedAt: Date.now(),
  }).catch(() => {});
}

function buildSimulatedBets(
  roundNumber: number,
  phase: CrashPhase,
  liveMult: number,
  crashPoint: number
) {
  const sim = generateSimulatedBets(roundNumber);
  const rows: SimBetDisplay[] = sim.rows.map((r, idx) => {
    const cashed =
      phase === 'flight'
        ? liveMult >= r.targetCashout
        : phase === 'crashed'
          ? r.targetCashout < crashPoint
          : false;

    if (cashed) {
      return {
        id: r.id,
        userId: String(100000000 + ((roundNumber * 37 + idx * 19) % 89999999)),
        stake: r.stake,
        targetCashout: r.targetCashout,
        cashedOutAt: r.targetCashout,
        winAmount: Number((r.stake * r.targetCashout).toFixed(2)),
        status: 'cashed_out',
      };
    }

    return {
      id: r.id,
      userId: String(100000000 + ((roundNumber * 37 + idx * 19) % 89999999)),
      stake: r.stake,
      targetCashout: r.targetCashout,
      cashedOutAt: null,
      winAmount: 0,
      status: phase === 'crashed' ? 'lost' : 'active',
    };
  });

  return {
    rows,
    totalBetsCount: sim.totalBetsCount,
    baseTotalPool: sim.baseTotalPool,
  };
}

function getInitialRoundSeed() {
  const now = Date.now();
  const cycleMs = 24000;
  const sinceEpoch = Math.max(0, now - GLOBAL_EPOCH_MS);
  const roundNumber = 1320 + Math.floor(sinceEpoch / cycleMs);
  const elapsedInCycle = sinceEpoch % cycleMs;
  const crashPoint = generateCrashPoint(roundNumber);

  if (elapsedInCycle < WAITING_DURATION_MS) {
    return {
      roundNumber,
      roundStartedAt: now - elapsedInCycle,
      crashPoint,
      phase: 'betting' as CrashPhase,
      phaseElapsedMs: elapsedInCycle,
    };
  }

  const flightDurationMs = flightMsForMultiplier(Math.max(1.01, crashPoint));
  const flightElapsed = elapsedInCycle - WAITING_DURATION_MS;
  if (flightElapsed < flightDurationMs) {
    return {
      roundNumber,
      roundStartedAt: now - elapsedInCycle,
      crashPoint,
      phase: 'flight' as CrashPhase,
      phaseElapsedMs: flightElapsed,
    };
  }

  return {
    roundNumber: roundNumber + 1,
    roundStartedAt: now,
    crashPoint: generateCrashPoint(roundNumber + 1),
    phase: 'betting' as CrashPhase,
    phaseElapsedMs: 0,
  };
}

interface CountdownSpinnerProps {
  countdown: number;
  isWaiting?: boolean;
  segmentCount?: number;
  className?: string;
}

const CountdownSpinner: React.FC<CountdownSpinnerProps> = ({
  countdown,
  isWaiting = true,
  segmentCount = 7,
  className = '',
}) => {
  const [visible, setVisible] = useState(false);
  const [sizePx, setSizePx] = useState(0);
  const maxCountdownRef = useRef<number | null>(null);
  const containerRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (!isWaiting) return;
    const raf = requestAnimationFrame(() => setVisible(true));
    return () => cancelAnimationFrame(raf);
  }, [isWaiting]);

  useEffect(() => {
    const el = containerRef.current;
    if (!el) return;
    const measure = () => setSizePx(el.clientWidth);
    measure();
    if (typeof ResizeObserver === 'undefined') return;
    const ro = new ResizeObserver(measure);
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  if (isWaiting && (maxCountdownRef.current === null || countdown > maxCountdownRef.current)) {
    maxCountdownRef.current = countdown;
  }

  if (!isWaiting) return null;

  const totalSegs = maxCountdownRef.current ?? countdown;
  const elapsedSteps = Math.max(0, totalSegs - countdown);
  const stepAngle = Math.PI / (segmentCount - 1);
  const radiusPx = sizePx * 0.42;
  const topAngle = Math.PI / 2;
  const markerLeft = 50 + (radiusPx / Math.max(1, sizePx)) * 100 * Math.cos(topAngle);
  const markerTop = 50 + (radiusPx / Math.max(1, sizePx)) * 100 * Math.sin(topAngle);

  return (
    <div
      ref={containerRef}
      className={`pointer-events-none relative ${className}`}
      style={{
        width: 'clamp(120px, 34vw, 160px)',
        height: 'clamp(120px, 34vw, 160px)',
        opacity: visible ? 1 : 0,
        transform: `scale(${visible ? 1 : 0.85})`,
        transition: 'opacity 180ms ease-out, transform 180ms ease-out',
      }}
    >
      {sizePx > 0 &&
        Array.from({ length: segmentCount }).map((_, idx) => {
          const angle = Math.PI / 2 + (idx - elapsedSteps) * stepAngle;
          const passed = angle > (3 * Math.PI) / 2 + 0.001;
          const upcoming = angle < Math.PI / 2 - 0.001;
          if (upcoming) return null;
          const leftPct = 50 + (radiusPx / sizePx) * 100 * Math.cos(angle);
          const topPct = 50 + (radiusPx / sizePx) * 100 * Math.sin(angle);
          return (
            <span
              key={idx}
              className="absolute rounded-full bg-white"
              style={{
                left: `${leftPct}%`,
                top: `${topPct}%`,
                width: Math.max(14, sizePx * 0.1),
                height: Math.max(5, sizePx * 0.035),
                transform: `translate(-50%, -50%) translateY(${passed ? 14 : 0}px)`,
                opacity: passed ? 0 : 1,
                transition:
                  'left 320ms ease-in-out, top 320ms ease-in-out, transform 320ms ease-out, opacity 320ms ease-out',
                boxShadow: '0 0 4px rgba(255,255,255,0.35)',
              }}
            />
          );
        })}

      {sizePx > 0 && countdown > 0 && (
        <span
          className="absolute rounded-full bg-orange-500 crash-marker-shake"
          style={{
            left: `${markerLeft}%`,
            top: `${markerTop}%`,
            width: Math.max(16, sizePx * 0.11),
            height: Math.max(6, sizePx * 0.04),
            transform: 'translate(-50%, -50%)',
            boxShadow: '0 0 10px rgba(249,115,22,0.85)',
          }}
        />
      )}

      <span
        key={countdown}
        className="absolute left-1/2 top-1/2 -translate-x-1/2 -translate-y-1/2 font-sans font-bold leading-none text-white"
        style={{
          fontSize: 'clamp(34px, 9vw, 52px)',
          animation: 'crashSpinnerNumIn 180ms ease-out',
        }}
      >
        {countdown}
      </span>
    </div>
  );
};

interface BetCardProps {
  canBet: boolean;
  canCashout: boolean;
  myBet: SlotActiveBet | null;
  displayMult: number;
  minBet: number;
  maxBet: number;
  balance: number;
  minDeposit: number;
  onPlace: (amount: number, autoCashout: number | null) => boolean;
  onCashOut: () => void;
  onNotifyError: (msg: string) => void;
}

const BetCard: React.FC<BetCardProps> = ({
  canBet,
  canCashout,
  myBet,
  displayMult,
  minBet,
  maxBet,
  balance,
  minDeposit,
  onPlace,
  onCashOut,
  onNotifyError,
}) => {
  const [stakeStr, setStakeStr] = useState('10');
  const [autoBet, setAutoBet] = useState(false);
  const [autoCashoutChecked, setAutoCashoutChecked] = useState(false);
  const [autoCashoutStr, setAutoCashoutStr] = useState('2.00');
  const [queuedNextStake, setQueuedNextStake] = useState<number | null>(null);
  const autoPlacedThisRoundRef = useRef(false);

  const getAutoCashoutVal = useCallback((): number | null => {
    if (!autoCashoutChecked || !autoCashoutStr) return null;
    const parsed = parseFloat(autoCashoutStr);
    return Number.isFinite(parsed) && parsed >= 1.01 ? Number(parsed.toFixed(2)) : null;
  }, [autoCashoutChecked, autoCashoutStr]);

  // Execute queued bet as soon as betting opens
  useEffect(() => {
    if (canBet && queuedNextStake !== null) {
      const amount = queuedNextStake;
      setQueuedNextStake(null);
      onPlace(amount, getAutoCashoutVal());
    }
  }, [canBet, queuedNextStake, getAutoCashoutVal, onPlace]);

  // Execute auto-bet once per betting window
  useEffect(() => {
    if (!canBet) {
      autoPlacedThisRoundRef.current = false;
      return;
    }
    if (!autoBet || myBet || autoPlacedThisRoundRef.current) return;
    const parsed = parseFloat(stakeStr);
    if (!Number.isFinite(parsed) || parsed < minBet || parsed > maxBet || parsed > balance) {
      return;
    }
    autoPlacedThisRoundRef.current = true;
    onPlace(parsed, getAutoCashoutVal());
  }, [autoBet, canBet, myBet, stakeStr, minBet, maxBet, balance, getAutoCashoutVal, onPlace]);

  const validateAndParse = (): number | null => {
    if (balance <= 0) {
      onNotifyError(`رصيدك صفر! يرجى الإيداع أولاً (أقل إيداع ${minDeposit} ج.م)`);
      return null;
    }
    const parsed = parseFloat(stakeStr);
    if (!Number.isFinite(parsed) || parsed < minBet || parsed > maxBet) {
      onNotifyError(`الرهان من ${minBet} إلى ${maxBet} ج.م`);
      return null;
    }
    if (parsed > balance) {
      onNotifyError('الرصيد غير كافٍ — يرجى الإيداع أولاً');
      return null;
    }
    return Number(parsed.toFixed(2));
  };

  const isNextRoundMode = !canBet && !canCashout && !myBet;

  return (
    <div
      className={`rounded-md bg-[var(--crash-surface)] p-2.5 border ${
        myBet ? 'border-[#43e55b]/25' : 'border-white/5'
      }`}
    >
      <div className="flex gap-2">
        <div className="relative flex-1">
          <input
            type="number"
            inputMode="decimal"
            value={stakeStr}
            onChange={(e) => setStakeStr(e.target.value)}
            min={minBet}
            className="h-10 w-full rounded-[4px] bg-white px-3 pr-9 text-[17px] font-bold text-[#14162a] outline-none disabled:opacity-60"
          />
          <button
            type="button"
            onClick={() => setStakeStr('')}
            className="absolute right-2 top-1/2 -translate-y-1/2 text-gray-400"
            aria-label="مسح"
          >
            <X size={18} strokeWidth={2.5} />
          </button>
        </div>

        <button
          type="button"
          onClick={() => {
            playClickSound();
            setAutoBet((prev) => !prev);
          }}
          className={`w-32 rounded-[4px] px-1 text-[10px] font-black uppercase leading-none tracking-tight ${
            autoBet
              ? 'bg-[#ff6a00] text-white'
              : 'border border-[#ff6a00] text-[#ff6a00] bg-transparent'
          }`}
        >
          {autoBet ? (
            <>
              اللعب التلقائي
              <br />
              مفعّل
            </>
          ) : (
            <>
              تفعيل
              <br />
              اللعب التلقائي
            </>
          )}
        </button>
      </div>

      <div className="mt-2 flex gap-2">
        <div className="grid flex-1 grid-cols-3 gap-1.5">
          {PRESET_STAKES.map((amt) => (
            <button
              key={amt}
              type="button"
              onClick={() => {
                playClickSound();
                setStakeStr(String(amt));
              }}
              className="rounded-[4px] bg-[#26293c] py-2 text-[12px] font-bold text-white transition-colors hover:bg-[#2d304a]"
            >
              {amt}
            </button>
          ))}
        </div>

        {canCashout && myBet ? (
          <button
            type="button"
            onClick={onCashOut}
            className="flex w-32 flex-col items-center justify-center rounded-[6px] bg-[#43e55b] text-[#0d0e1b] text-[15px] font-black leading-tight shadow-[0_4px_0_0_#2d9d3e] transition-all active:translate-y-1 active:shadow-none disabled:opacity-60"
          >
            <span className="text-[10px] font-bold opacity-70">تحصيل الأرباح</span>
            <span>{(myBet.stake * displayMult).toFixed(2)}</span>
          </button>
        ) : isNextRoundMode ? (
          <button
            type="button"
            onClick={() => {
              if (queuedNextStake !== null) {
                playClickSound();
                setQueuedNextStake(null);
                return;
              }
              const valid = validateAndParse();
              if (valid !== null) {
                playClickSound();
                setQueuedNextStake(valid);
              }
            }}
            className={`flex w-32 flex-col items-center justify-center rounded-[6px] px-2 text-center text-[12px] font-black leading-tight transition-all active:translate-y-1 active:shadow-none ${
              queuedNextStake === null
                ? 'bg-[#ff6a00] text-white shadow-[0_4px_0_0_#b34b00]'
                : 'bg-[#26293c] text-[#ff6a00] border border-[#ff6a00]'
            }`}
          >
            {queuedNextStake === null ? (
              <>
                رهان الجولة
                <br />
                التالية
              </>
            ) : (
              <>
                إلغاء
                <br />
                الحجز
              </>
            )}
          </button>
        ) : (
          <button
            type="button"
            disabled={!canBet}
            onClick={() => {
              const valid = validateAndParse();
              if (valid !== null) {
                onPlace(valid, getAutoCashoutVal());
              }
            }}
            className="flex w-32 flex-col items-center justify-center rounded-[6px] bg-[#ff6a00] px-2 text-center text-[14px] font-black leading-tight text-white shadow-[0_4px_0_0_#b34b00] transition-all active:translate-y-1 active:shadow-none disabled:opacity-50 disabled:shadow-none"
          >
            {myBet ? (
              'تم الرهان'
            ) : (
              <>
                وضع
                <br />
                رهان
              </>
            )}
          </button>
        )}
      </div>

      <div className="mt-2 flex items-center justify-between gap-3">
        <label className="flex items-center gap-2 text-[11px] font-semibold text-white/60">
          <input
            type="checkbox"
            checked={autoCashoutChecked}
            onChange={(e) => setAutoCashoutChecked(e.target.checked)}
            className="h-4 w-4 accent-[#ff6a00]"
          />
          تحصيل تلقائي
        </label>

        <div className="flex items-center gap-2">
          <input
            type="number"
            step="0.01"
            min="1.01"
            value={autoCashoutStr}
            onChange={(e) => setAutoCashoutStr(e.target.value)}
            disabled={!autoCashoutChecked}
            className="h-8 w-20 rounded-[4px] bg-[#26293c] px-2 text-center text-[13px] font-bold text-white outline-none disabled:opacity-50"
          />
          <span className="text-[13px] font-bold text-white/60">x</span>
        </div>
      </div>
    </div>
  );
};

export const CrashPage: React.FC = () => {
  const {
    user,
    settings,
    clearCrashNextPoint,
    navigate,
    adjustBalance,
    toast,
  } = useApp();

  const balance = user?.balance ?? 0;
  const minBet = Math.max(1, settings.minBet || 10);
  const maxBet = Math.max(minBet, settings.maxBet || 5000);
  const minDeposit = settings.minDeposit || 50;
  const historyStorageKey = `ziko_5fa27_crash_history_${user?.account_number ?? 'guest'}`;

  const bootRef = useRef<{
    seed: ReturnType<typeof getInitialRoundSeed>;
    perfNow: number;
  } | null>(null);
  if (bootRef.current === null) {
    bootRef.current = {
      seed: getInitialRoundSeed(),
      perfNow: performance.now(),
    };
  }

  const init = bootRef.current.seed;
  const initPhaseStartPerf = bootRef.current.perfNow - init.phaseElapsedMs;
  const initMult =
    init.phase === 'flight'
      ? Math.min(multiplierAtFlightMs(init.phaseElapsedMs), init.crashPoint)
      : 1.0;
  const initSim = buildSimulatedBets(init.roundNumber, init.phase, initMult, init.crashPoint);

  const [roundNumber, setRoundNumber] = useState<number>(init.roundNumber);
  const [phase, setPhase] = useState<CrashPhase>(init.phase);
  const [crashPoint, setCrashPoint] = useState<number>(init.crashPoint);
  const [crashedMultiplier, setCrashedMultiplier] = useState<number>(init.crashPoint);
  const [countdownMs, setCountdownMs] = useState<number>(
    init.phase === 'betting' ? Math.max(0, WAITING_DURATION_MS - init.phaseElapsedMs) : 0
  );
  const [liveMult, setLiveMult] = useState<number>(initMult);
  const [flightProgressMs, setFlightProgressMs] = useState<number>(
    init.phase === 'flight' ? init.phaseElapsedMs : 0
  );
  const [showHistory, setShowHistory] = useState<boolean>(false);

  const [slotBets, setSlotBets] = useState<[SlotActiveBet | null, SlotActiveBet | null]>([
    null,
    null,
  ]);
  const [simBets, setSimBets] = useState<SimBetDisplay[]>(initSim.rows);
  const [simStats, setSimStats] = useState<{ count: number; basePool: number }>({
    count: initSim.totalBetsCount,
    basePool: initSim.baseTotalPool,
  });

  const [historyRounds, setHistoryRounds] = useState<HistoryEntry[]>(() => {
    try {
      const raw = sessionStorage.getItem(historyStorageKey);
      if (raw) {
        const parsed = unsealVault<HistoryEntry[]>(raw);
        if (Array.isArray(parsed) && parsed.length > 0) return parsed;
        sessionStorage.removeItem(historyStorageKey);
      }
    } catch {
      // Ignore storage errors
    }
    return Array.from({ length: 14 }, (_, idx) => {
      const rn = init.roundNumber - 1 - idx;
      return {
        id: `seed-${rn}`,
        roundNumber: rn,
        crash_multiplier: generateCrashPoint(rn),
      };
    });
  });

  const phaseRef = useRef<CrashPhase>(phase);
  phaseRef.current = phase;
  const roundNumberRef = useRef<number>(roundNumber);
  roundNumberRef.current = roundNumber;
  const crashPointRef = useRef<number>(init.crashPoint);
  const phaseStartRef = useRef<number>(initPhaseStartPerf);
  const roundStartedAtRef = useRef<number>(init.roundStartedAt);
  const slotBetsRef = useRef<[SlotActiveBet | null, SlotActiveBet | null]>(slotBets);
  slotBetsRef.current = slotBets;
  const settingsRef = useRef(settings);
  settingsRef.current = settings;
  const adjustBalanceRef = useRef(adjustBalance);
  adjustBalanceRef.current = adjustBalance;
  const clearCrashNextPointRef = useRef(clearCrashNextPoint);
  clearCrashNextPointRef.current = clearCrashNextPoint;
  const lastSettledRoundRef = useRef<number>(-1);

  useEffect(() => {
    try {
      sessionStorage.setItem(historyStorageKey, sealVault(historyRounds.slice(0, 30)));
    } catch {
      // Ignore storage errors
    }
  }, [historyRounds, historyStorageKey]);

  useEffect(() => {
    const forced = settings.crashNextPoint;
    if (phase === 'betting' && forced && forced >= 1.0) {
      const safeForced = Number(Math.min(MAX_CRASH_POINT, forced).toFixed(2));
      crashPointRef.current = safeForced;
      setCrashPoint(safeForced);
    }
  }, [phase, settings.crashNextPoint]);

  useEffect(() => {
    syncCrashLiveRtdb({
      roundNumber: init.roundNumber,
      phase: init.phase,
      crashPoint: init.crashPoint,
      countdownSeconds: Math.max(1, Math.ceil((WAITING_DURATION_MS - init.phaseElapsedMs) / 1000)),
      startedAt: init.roundStartedAt,
    });
  }, [init.roundNumber, init.phase, init.crashPoint, init.phaseElapsedMs, init.roundStartedAt]);

  const cashOutSlot = useCallback(
    (slotIdx: 0 | 1, atMultiplier: number) => {
      const current = slotBetsRef.current[slotIdx];
      if (!current || current.cashedOutAt !== null) return;

      const cappedMult = Number(Math.min(MAX_CRASH_POINT, Math.max(1, atMultiplier)).toFixed(2));
      const winAmount = Number((current.stake * cappedMult).toFixed(2));

      setSlotBets((prev) => {
        const next: [SlotActiveBet | null, SlotActiveBet | null] = [prev[0], prev[1]];
        const curr = next[slotIdx];
        if (!curr || curr.cashedOutAt !== null) return prev;
        next[slotIdx] = {
          ...curr,
          cashedOutAt: cappedMult,
          winAmount,
        };
        return next;
      });

      adjustBalanceRef.current(winAmount);
      playWinSound();
      toast.success(`تم تحصيل ${formatMoney(winAmount)} ج.م (x${cappedMult.toFixed(2)})`);
    },
    [toast]
  );

  // Main 60fps loop
  useEffect(() => {
    let rafId = 0;

    const tick = (now: number) => {
      const elapsed = now - phaseStartRef.current;
      const currentPhase = phaseRef.current;

      if (currentPhase === 'betting') {
        const remaining = Math.max(0, WAITING_DURATION_MS - elapsed);
        setCountdownMs(remaining);

        if (elapsed >= WAITING_DURATION_MS) {
          const forced = settingsRef.current.crashNextPoint;
          if (forced && forced >= 1.0) {
            const safeForced = Number(Math.min(MAX_CRASH_POINT, forced).toFixed(2));
            crashPointRef.current = safeForced;
            setCrashPoint(safeForced);
            clearCrashNextPointRef.current();
          }

          phaseStartRef.current = now;
          phaseRef.current = 'flight';
          setPhase('flight');
          setLiveMult(1.0);
          setFlightProgressMs(0);

          syncCrashLiveRtdb({
            roundNumber: roundNumberRef.current,
            phase: 'flight',
            crashPoint: crashPointRef.current,
            countdownSeconds: 0,
            startedAt: roundStartedAtRef.current,
          });
        }
      } else if (currentPhase === 'flight') {
        const targetCp = crashPointRef.current;
        const rawMult = multiplierAtFlightMs(elapsed);

        if (rawMult >= targetCp || rawMult >= MAX_CRASH_POINT) {
          const finalCrash = Number(Math.min(MAX_CRASH_POINT, targetCp).toFixed(2));
          if (lastSettledRoundRef.current !== roundNumberRef.current) {
            lastSettledRoundRef.current = roundNumberRef.current;

            phaseStartRef.current = now;
            phaseRef.current = 'crashed';
            setPhase('crashed');
            setLiveMult(finalCrash);
            setCrashedMultiplier(finalCrash);
            setFlightProgressMs(elapsed);

            syncCrashLiveRtdb({
              roundNumber: roundNumberRef.current,
              phase: 'crashed',
              crashPoint: finalCrash,
              countdownSeconds: 0,
              startedAt: roundStartedAtRef.current,
            });

            setSimBets((prev) =>
              prev.map((row) => {
                if (row.cashedOutAt !== null) return row;
                if (row.targetCashout < finalCrash) {
                  return {
                    ...row,
                    cashedOutAt: row.targetCashout,
                    winAmount: Number((row.stake * row.targetCashout).toFixed(2)),
                    status: 'cashed_out',
                  };
                }
                return { ...row, status: 'lost', winAmount: 0 };
              })
            );

            // Settle any pending auto-cashout below crashPoint or mark lost
            const activeSlots = slotBetsRef.current;
            let hadUnsettledLoss = false;
            ([0, 1] as const).forEach((idx) => {
              const bet = activeSlots[idx];
              if (bet && bet.cashedOutAt === null) {
                if (bet.autoCashout !== null && bet.autoCashout < finalCrash) {
                  cashOutSlot(idx, bet.autoCashout);
                } else {
                  hadUnsettledLoss = true;
                }
              }
            });
            if (hadUnsettledLoss) {
              playLoseSound();
            }

            const finishedRound = roundNumberRef.current;
            setHistoryRounds((prev) => {
              if (prev.some((h) => h.roundNumber === finishedRound)) return prev;
              return [
                {
                  id: `r-${finishedRound}-${Date.now()}`,
                  roundNumber: finishedRound,
                  crash_multiplier: finalCrash,
                },
                ...prev.slice(0, 29),
              ];
            });
          }
        } else {
          setLiveMult(rawMult);
          setFlightProgressMs(elapsed);

          setSimBets((prev) => {
            let changed = false;
            const next = prev.map((row) => {
              if (row.cashedOutAt === null && rawMult >= row.targetCashout) {
                changed = true;
                return {
                  ...row,
                  cashedOutAt: row.targetCashout,
                  winAmount: Number((row.stake * row.targetCashout).toFixed(2)),
                  status: 'cashed_out' as const,
                };
              }
              return row;
            });
            return changed ? next : prev;
          });

          ([0, 1] as const).forEach((idx) => {
            const bet = slotBetsRef.current[idx];
            if (
              bet &&
              bet.cashedOutAt === null &&
              bet.autoCashout !== null &&
              rawMult >= bet.autoCashout
            ) {
              cashOutSlot(idx, bet.autoCashout);
            }
          });
        }
      } else if (currentPhase === 'crashed') {
        if (elapsed >= CRASH_PAUSE_MS) {
          const nextRound = roundNumberRef.current + 1;
          roundNumberRef.current = nextRound;
          setRoundNumber(nextRound);

          const forced = settingsRef.current.crashNextPoint;
          let nextCp = generateCrashPoint(nextRound);
          if (forced && forced >= 1.0) {
            nextCp = Number(Math.min(MAX_CRASH_POINT, forced).toFixed(2));
            clearCrashNextPointRef.current();
          }

          crashPointRef.current = nextCp;
          setCrashPoint(nextCp);
          setCrashedMultiplier(nextCp);
          roundStartedAtRef.current = Date.now();
          phaseStartRef.current = now;
          phaseRef.current = 'betting';
          setPhase('betting');
          setCountdownMs(WAITING_DURATION_MS);
          setLiveMult(1.0);
          setFlightProgressMs(0);
          setSlotBets([null, null]);

          const nextSim = buildSimulatedBets(nextRound, 'betting', 1.0, nextCp);
          setSimBets(nextSim.rows);
          setSimStats({ count: nextSim.totalBetsCount, basePool: nextSim.baseTotalPool });

          syncCrashLiveRtdb({
            roundNumber: nextRound,
            phase: 'betting',
            crashPoint: nextCp,
            countdownSeconds: Math.ceil(WAITING_DURATION_MS / 1000),
            startedAt: roundStartedAtRef.current,
          });
        }
      }

      rafId = requestAnimationFrame(tick);
    };

    rafId = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(rafId);
  }, [cashOutSlot]);

  const handlePlaceSlotBet = useCallback(
    (slotIdx: 0 | 1, amount: number, autoCashout: number | null): boolean => {
      if (phaseRef.current !== 'betting') return false;
      if (slotBetsRef.current[slotIdx] !== null) return false;
      if (amount > balance || amount < minBet || amount > maxBet) {
        toast.error('الرصيد غير كافٍ أو قيمة الرهان غير صالحة');
        return false;
      }

      const rounded = Number(amount.toFixed(2));
      adjustBalance(-rounded);
      playClickSound();
      setSlotBets((prev) => {
        const next: [SlotActiveBet | null, SlotActiveBet | null] = [prev[0], prev[1]];
        next[slotIdx] = {
          stake: rounded,
          autoCashout,
          cashedOutAt: null,
          winAmount: 0,
        };
        return next;
      });
      return true;
    },
    [adjustBalance, balance, maxBet, minBet, toast]
  );

  // Trajectory curve geometry matching eg1xbet.lovable.app
  const normProgress = phase === 'betting' ? 0 : Math.max(0, Math.min(1, flightProgressMs / 6500));
  const curveX = (p: number) => 6 + p * 76;
  const curveY = (p: number) => 92 - 76 * Math.pow(p, 1.85);
  const planeX = curveX(normProgress);
  const planeY = curveY(normProgress);

  const linePathD = (() => {
    let d = `M ${curveX(0).toFixed(2)} ${curveY(0).toFixed(2)}`;
    for (let i = 1; i <= 40; i++) {
      const t = (normProgress * i) / 40;
      d += ` L ${curveX(t).toFixed(2)} ${curveY(t).toFixed(2)}`;
    }
    return d;
  })();
  const areaPathD = `${linePathD} L ${planeX.toFixed(2)} 92 L ${curveX(0).toFixed(2)} 92 Z`;

  const countdownSec = Math.max(1, Math.ceil(countdownMs / 1000));
  const displayMult = phase === 'crashed' ? crashedMultiplier : Math.min(liveMult, crashPoint);

  // User rows + simulated rows for live table & stats
  const myAccountDigits = user?.account_number || user?.id || '';
  const myDisplayRows = slotBets
    .map((b, idx) => {
      if (!b) return null;
      const isWin = b.cashedOutAt !== null;
      const isLoss = phase === 'crashed' && !isWin;
      return {
        id: `me-${roundNumber}-${idx}`,
        isMe: true,
        label: maskAccountLabel(myAccountDigits, 'me'),
        stake: b.stake,
        cashedOutAt: b.cashedOutAt,
        winAmount: b.winAmount,
        status: isWin ? ('cashed_out' as const) : isLoss ? ('lost' as const) : ('active' as const),
      };
    })
    .filter((x): x is NonNullable<typeof x> => x !== null);

  const allDisplayRows = [
    ...myDisplayRows,
    ...simBets.map((r) => ({
      id: r.id,
      isMe: false,
      label: maskAccountLabel(r.userId, r.id),
      stake: r.stake,
      cashedOutAt: r.cashedOutAt,
      winAmount: r.winAmount,
      status: r.status,
    })),
  ];

  const myStakeSum = myDisplayRows.reduce((acc, r) => acc + r.stake, 0);
  const myWinSum = myDisplayRows.reduce((acc, r) => acc + r.winAmount, 0);
  const simWinSum = simBets.reduce((acc, r) => acc + r.winAmount, 0);

  const totalBetsCount = simStats.count + myDisplayRows.length;
  const totalPool = Number((simStats.basePool + myStakeSum).toFixed(2));
  const totalWinPool =
    phase === 'betting' ? 0 : Number((simWinSum * 0.55 + myWinSum).toFixed(2));

  return (
    <div
      className="min-h-screen bg-[var(--crash-bg)] text-white pb-8 max-w-md sm:max-w-lg lg:max-w-2xl mx-auto"
      dir="ltr"
    >
      {/* Top Bar */}
      <div className="flex items-center justify-between px-4 pt-6 pb-4">
        <button
          type="button"
          onClick={() => navigate('lobby')}
          className="text-white/90"
          aria-label="رجوع"
        >
          <ArrowRight size={28} className="rotate-180" strokeWidth={2.5} />
        </button>

        <div className="flex items-center gap-2 rounded-full bg-[#202235] px-4 py-2">
          <span className="font-mono text-[14px] font-bold" dir="rtl">
            ج.م {formatMoney(balance)}
          </span>
          <button
            type="button"
            onClick={() => navigate('deposit')}
            className="grid h-5 w-5 place-items-center rounded-full text-[#43e55b]"
            aria-label="إيداع"
          >
            <Plus size={18} strokeWidth={3} />
          </button>
        </div>

        <SiteLogo
          name={settings.platformName}
          lightText
          className="h-8 w-20 object-contain"
        />
      </div>

      {/* Mode Tabs */}
      <div className="bg-[#1a1c2c] px-2 py-2">
        <div className="grid grid-cols-2 gap-2">
          <button
            type="button"
            onClick={() => setShowHistory(false)}
            className={`rounded px-3 py-1.5 text-[12px] font-bold uppercase tracking-wider ${
              showHistory
                ? 'border border-white/10 bg-[#14162a] text-white/50'
                : 'border border-[#ff6a00] text-[#ff6a00] bg-transparent'
            }`}
          >
            الشروط والأحكام
          </button>

          <button
            type="button"
            onClick={() => setShowHistory((prev) => !prev)}
            className={`flex items-center justify-center gap-2 rounded px-3 py-1.5 text-[12px] font-bold uppercase tracking-wider ${
              showHistory
                ? 'bg-gradient-to-r from-[#ff6a00] to-[#ee4d00] text-white shadow-lg shadow-orange-900/20'
                : 'border border-[#ff6a00] text-[#ff6a00] bg-transparent'
            }`}
          >
            <History size={14} strokeWidth={2.5} />
            السجل
          </button>
        </div>
      </div>

      {/* Flight Arena & Optional History Strip */}
      <div className="px-3 mt-2">
        <div className="relative h-[240px] rounded-lg bg-gradient-to-b from-[#1a1c2c] to-[#14162a] overflow-hidden border border-white/5">
          {/* Top-right Yellow Crash Point Box */}
          <div className="absolute right-3 top-3 z-30 w-[172px] rounded-[6px] border border-amber-300/70 bg-amber-300 px-3 py-2 text-right shadow-[0_4px_14px_rgba(0,0,0,0.22)]">
            <p className="text-[10px] font-bold leading-none text-amber-950/70">
              {phase === 'crashed' ? 'نتيجة الانفجار المؤكدة' : 'نقطة انفجار الجولة الحالية'}
            </p>
            <p className="mt-1 font-mono text-[19px] font-extrabold leading-none text-amber-950">
              {Number(phase === 'crashed' ? crashedMultiplier : crashPoint).toFixed(2)}x
            </p>
          </div>

          {/* SVG Background & Trajectory Curve */}
          <svg
            className="absolute inset-0 h-full w-full"
            viewBox="0 0 100 100"
            preserveAspectRatio="none"
            aria-hidden="true"
          >
            <path
              d="M0 62 L12 52 L22 60 L34 46 L46 58 L58 48 L70 60 L82 50 L92 58 L100 52 L100 100 L0 100 Z"
              fill="rgba(255,255,255,0.035)"
            />
            <path
              d="M0 72 L10 64 L20 71 L32 60 L44 70 L56 62 L68 72 L80 64 L90 71 L100 66 L100 100 L0 100 Z"
              fill="rgba(255,255,255,0.045)"
            />
            {[16, 32, 48, 64, 80].map((yPos) => (
              <line
                key={yPos}
                x1="2"
                x2="100"
                y1={yPos}
                y2={yPos}
                stroke="rgba(255,255,255,0.09)"
                strokeDasharray="1.2 2"
                strokeWidth="0.3"
              />
            ))}
            <line
              x1="3"
              x2="3"
              y1="4"
              y2="92"
              stroke="rgba(255,255,255,0.18)"
              strokeWidth="0.4"
            />
            <line
              x1="3"
              x2="100"
              y1="92"
              y2="92"
              stroke="rgba(255,255,255,0.18)"
              strokeWidth="0.4"
            />
            {[10, 26, 42, 58, 74, 90].map((yDot) => (
              <circle key={yDot} cx="3" cy={yDot} r="0.7" fill="rgba(255,255,255,0.3)" />
            ))}
            {[14, 30, 46, 62, 78, 94].map((xDot) => (
              <circle key={xDot} cx={xDot} cy="96" r="0.7" fill="rgba(255,255,255,0.25)" />
            ))}

            {phase !== 'betting' && (
              <>
                <path d={areaPathD} fill="rgba(255,204,0,0.08)" stroke="none" />
                <path
                  d={linePathD}
                  fill="none"
                  stroke="rgba(255,215,0,0.28)"
                  strokeWidth="3"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                />
                <path
                  d={linePathD}
                  fill="none"
                  stroke="#ffcc00"
                  strokeWidth="1.2"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                />
              </>
            )}
          </svg>

          {/* Flying Plane Sprite */}
          {phase === 'flight' && (
            <div
              className="absolute"
              style={{
                left: `${planeX}%`,
                top: `${planeY}%`,
                transform: 'translate(-50%, -50%)',
                willChange: 'left, top',
              }}
            >
              <img
                src={crashPlaneImg}
                alt="طائرة اللعبة"
                className="h-12 w-16 object-contain drop-shadow-[0_0_14px_rgba(255,204,0,0.85)]"
                draggable={false}
              />
            </div>
          )}

          {/* Crash Puff Explosion */}
          {phase === 'crashed' && (
            <div
              key={`puff-${roundNumber}`}
              className="pointer-events-none absolute"
              style={{ left: `${planeX}%`, top: `${planeY}%` }}
            >
              {PUFF_PARTICLES.map((p, idx) => (
                <span
                  key={idx}
                  className="crash-puff absolute rounded-full blur-[2px]"
                  style={
                    {
                      width: p.s,
                      height: p.s,
                      background: p.c,
                      '--px': `${p.x}px`,
                      '--py': `${p.y}px`,
                      animationDelay: `${p.d}ms`,
                    } as React.CSSProperties
                  }
                />
              ))}
            </div>
          )}

          {/* Countdown Radial Spinner during Betting */}
          {phase === 'betting' && (
            <div className="absolute right-3 bottom-4 z-20">
              <CountdownSpinner countdown={countdownSec} isWaiting segmentCount={7} />
            </div>
          )}

          {/* Live Multiplier Readout */}
          {phase !== 'betting' && (
            <div className="absolute bottom-4 right-4">
              <div
                className={`font-mono text-[46px] font-extrabold leading-none tracking-tight ${
                  phase === 'crashed' ? 'text-red-500' : 'text-white'
                }`}
              >
                {displayMult.toFixed(2)}x
              </div>
            </div>
          )}
        </div>

        {/* History Multipliers Strip */}
        {showHistory && (
          <div className="mt-2 flex gap-1.5 overflow-x-auto no-scrollbar pb-1">
            {historyRounds.length === 0 && (
              <span className="text-[11px] text-white/50">لا يوجد سجل بعد</span>
            )}
            {historyRounds.map((h) => {
              const m = h.crash_multiplier;
              return (
                <div
                  key={h.id}
                  className={`shrink-0 rounded-full bg-[#1a1c2c] border border-white/5 px-2.5 py-1 text-[11px] font-bold font-mono ${
                    m >= 10 ? 'text-[#e4c34b]' : m >= 2 ? 'text-[#43e55b]' : 'text-[#ff6a6a]'
                  }`}
                >
                  {m.toFixed(2)}x
                </div>
              );
            })}
          </div>
        )}
      </div>

      {/* Dual Bet Controls */}
      <div className="px-3 mt-3 space-y-2">
        <BetCard
          canBet={phase === 'betting' && !slotBets[0]}
          canCashout={phase === 'flight' && slotBets[0] !== null && slotBets[0].cashedOutAt === null}
          myBet={slotBets[0]}
          displayMult={displayMult}
          minBet={minBet}
          maxBet={maxBet}
          balance={balance}
          minDeposit={minDeposit}
          onPlace={(amt, ac) => handlePlaceSlotBet(0, amt, ac)}
          onCashOut={() => cashOutSlot(0, displayMult)}
          onNotifyError={(msg) => toast.error(msg)}
        />

        <BetCard
          canBet={phase === 'betting' && !slotBets[1]}
          canCashout={phase === 'flight' && slotBets[1] !== null && slotBets[1].cashedOutAt === null}
          myBet={slotBets[1]}
          displayMult={displayMult}
          minBet={minBet}
          maxBet={maxBet}
          balance={balance}
          minDeposit={minDeposit}
          onPlace={(amt, ac) => handlePlaceSlotBet(1, amt, ac)}
          onCashOut={() => cashOutSlot(1, displayMult)}
          onNotifyError={(msg) => toast.error(msg)}
        />
      </div>

      {/* Orange Live Stats Strip */}
      <div className="mt-3 grid grid-cols-3 border-y border-white/20 bg-gradient-to-r from-[#ff6a00] to-[#ee4d00] px-3 py-2 text-center text-white">
        <div>
          <div className="text-[9px] font-bold uppercase tracking-tight opacity-80">
            عدد الرهانات
          </div>
          <div className="mt-0.5 flex items-center justify-center gap-1 text-[12px] font-black">
            <User size={11} strokeWidth={3} />
            {totalBetsCount}
          </div>
        </div>

        <div className="border-x border-white/20">
          <div className="text-[9px] font-bold uppercase tracking-tight opacity-80">
            إجمالي الرهانات
          </div>
          <div className="mt-0.5 text-[12px] font-black">{formatMoney(totalPool)} ج.م</div>
        </div>

        <div>
          <div className="text-[9px] font-bold uppercase tracking-tight opacity-80">
            إجمالي الأرباح
          </div>
          <div className="mt-0.5 text-[12px] font-black">{formatMoney(totalWinPool)} ج.م</div>
        </div>
      </div>

      {/* Live Bets Table */}
      <div className="mt-1">
        <div className="grid grid-cols-[1.3fr_0.7fr_1fr_1fr] border-b border-white/5 px-3 py-2 text-[9px] font-bold uppercase tracking-wider text-white/40">
          <div>المستخدم</div>
          <div className="text-center">المضاعف</div>
          <div className="text-right">الرهان</div>
          <div className="text-right">الربح</div>
        </div>

        <div className="divide-y divide-white/5">
          {allDisplayRows.length === 0 ? (
            <div className="py-8 text-center text-sm text-white/35" dir="rtl">
              لا توجد رهانات في هذه الجولة
            </div>
          ) : (
            allDisplayRows.map((row, idx) => {
              const multLabel =
                row.status === 'cashed_out' && row.cashedOutAt
                  ? `x${Number(row.cashedOutAt).toFixed(2)}`
                  : 'x0';
              const multColor =
                row.status === 'cashed_out'
                  ? 'text-[#43e55b]'
                  : row.status === 'lost'
                    ? 'text-[#ff6a6a]'
                    : 'text-white/45';
              const winColor = row.winAmount > 0 ? 'text-[#e4c34b]' : 'text-white/60';

              return (
                <div
                  key={row.id}
                  className={`grid grid-cols-[1.3fr_0.7fr_1fr_1fr] items-center px-3 py-2 text-[11px] font-semibold ${
                    idx % 2 === 0 ? 'bg-[#1a1c2c]/30' : 'bg-transparent'
                  } ${row.isMe ? 'ring-1 ring-inset ring-[#ff6a00]/40' : ''}`}
                >
                  <div className="truncate font-medium text-white/85">{row.label}</div>
                  <div className={`text-center font-bold ${multColor}`}>{multLabel}</div>
                  <div className="text-right font-bold text-white/85">
                    {formatMoney(row.stake)}
                  </div>
                  <div className={`text-right font-bold ${winColor}`}>
                    {row.winAmount > 0 ? formatMoney(row.winAmount) : '0'}
                  </div>
                </div>
              );
            })
          )}
        </div>
      </div>
    </div>
  );
};
