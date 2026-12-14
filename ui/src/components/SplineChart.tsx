import React, { useId, useMemo, useState } from "react";
import type { TimePoint } from "../types";

interface SplineChartProps {
  data: TimePoint[];
  height?: number;
  showTotal?: boolean;
}

interface Pt {
  x: number;
  y: number;
  point: TimePoint;
}

function buildSmoothPath(pts: Pt[]): string {
  if (pts.length === 0) return "";
  if (pts.length === 1) return `M ${pts[0].x} ${pts[0].y}`;
  let d = `M ${pts[0].x.toFixed(1)} ${pts[0].y.toFixed(1)}`;
  for (let i = 0; i < pts.length - 1; i++) {
    const p0 = pts[Math.max(i - 1, 0)];
    const p1 = pts[i];
    const p2 = pts[i + 1];
    const p3 = pts[Math.min(i + 2, pts.length - 1)];

    const cp1x = p1.x + (p2.x - p0.x) / 6;
    const cp1y = p1.y + (p2.y - p0.y) / 6;
    const cp2x = p2.x - (p3.x - p1.x) / 6;
    const cp2y = p2.y - (p3.y - p1.y) / 6;

    d += ` C ${cp1x.toFixed(1)} ${cp1y.toFixed(1)}, ${cp2x.toFixed(1)} ${cp2y.toFixed(1)}, ${p2.x.toFixed(1)} ${p2.y.toFixed(1)}`;
  }
  return d;
}

export const SplineChart: React.FC<SplineChartProps> = ({
  data,
  height = 210,
  showTotal = true,
}) => {
  const uid = useId().replace(/:/g, "");
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);

  const width = 680;
  const padX = 28;
  const padTop = 26;
  const padBottom = 30;
  const chartW = width - padX * 2;
  const chartH = height - padTop - padBottom;

  const { blockedPts, totalPts, maxBlocked, maxIdx } = useMemo(() => {
    const safe = data.length > 0 ? data : [{ label: "Now", total: 0, blocked: 0, safesearch: 0, doh_blocked: 0 }];
    const maxB = Math.max(...safe.map((d) => d.blocked), 10);
    const maxT = Math.max(...safe.map((d) => d.total), 20);
    let mIdx = 0;
    safe.forEach((d, idx) => {
      if (d.blocked >= safe[mIdx].blocked) mIdx = idx;
    });

    const stepX = safe.length > 1 ? chartW / (safe.length - 1) : 0;
    const xPos = (idx: number) => (safe.length === 1 ? padX + chartW / 2 : padX + idx * stepX);
    const bPts: Pt[] = safe.map((point, idx) => ({
      x: xPos(idx),
      y: padTop + chartH - (point.blocked / maxB) * chartH,
      point,
    }));
    const tPts: Pt[] = safe.map((point, idx) => ({
      x: xPos(idx),
      y: padTop + chartH - (point.total / maxT) * chartH,
      point,
    }));
    return { blockedPts: bPts, totalPts: tPts, maxBlocked: maxB, maxIdx: mIdx };
  }, [data, chartW, chartH]);

  const blockedLine = useMemo(() => buildSmoothPath(blockedPts), [blockedPts]);
  const totalLine = useMemo(() => buildSmoothPath(totalPts), [totalPts]);
  const blockedArea = useMemo(() => {
    if (blockedPts.length === 0) return "";
    const baseY = (padTop + chartH).toFixed(1);
    return `${blockedLine} L ${blockedPts[blockedPts.length - 1].x.toFixed(1)} ${baseY} L ${blockedPts[0].x.toFixed(1)} ${baseY} Z`;
  }, [blockedLine, blockedPts, chartH]);

  const activeIdx = hoverIdx ?? maxIdx;
  const activePt = blockedPts[activeIdx] ?? blockedPts[0];

  return (
    <div style={{ position: "relative", width: "100%", userSelect: "none" }}>
      <svg
        viewBox={`0 0 ${width} ${height}`}
        style={{ width: "100%", height: "auto", overflow: "visible", display: "block" }}
        onMouseLeave={() => setHoverIdx(null)}
      >
        <defs>
          <linearGradient id={`line_${uid}`} x1="0%" y1="0%" x2="100%" y2="0%">
            <stop offset="0%" stopColor="#2DD4BF" />
            <stop offset="40%" stopColor="#38BDF8" />
            <stop offset="72%" stopColor="#6366F1" />
            <stop offset="100%" stopColor="#9333EA" />
          </linearGradient>
          <linearGradient id={`area_${uid}`} x1="0%" y1="0%" x2="0%" y2="100%">
            <stop offset="0%" stopColor="#7C5CFA" stopOpacity="0.28" />
            <stop offset="55%" stopColor="#38BDF8" stopOpacity="0.12" />
            <stop offset="100%" stopColor="#2DD4BF" stopOpacity="0.0" />
          </linearGradient>
          <filter id={`glow_${uid}`} x="-40%" y="-40%" width="180%" height="180%">
            <feGaussianBlur stdDeviation="3.5" result="blur" />
            <feMerge>
              <feMergeNode in="blur" />
              <feMergeNode in="SourceGraphic" />
            </feMerge>
          </filter>
        </defs>

        {/* Soft Grid Lines */}
        {[0.25, 0.5, 0.75, 1].map((frac) => {
          const y = padTop + chartH * frac;
          return (
            <line
              key={frac}
              x1={padX}
              x2={width - padX}
              y1={y}
              y2={y}
              stroke="var(--divider)"
              strokeDasharray="4 5"
              strokeWidth="1"
            />
          );
        })}

        {/* Total Queries Subtle Background Curve */}
        {showTotal && totalPts.length > 1 && (
          <path
            d={totalLine}
            fill="none"
            stroke="var(--text-secondary)"
            strokeOpacity="0.22"
            strokeWidth="2"
            strokeDasharray="5 5"
          />
        )}

        {/* Blocked Area Fill */}
        {blockedArea && <path d={blockedArea} fill={`url(#area_${uid})`} />}

        {/* Blocked Main Clay Gradient Spline */}
        {blockedLine && (
          <path
            d={blockedLine}
            fill="none"
            stroke={`url(#line_${uid})`}
            strokeWidth="4"
            strokeLinecap="round"
            filter={`url(#glow_${uid})`}
          />
        )}

        {/* Active Vertical Guide */}
        {activePt && (
          <line
            x1={activePt.x}
            x2={activePt.x}
            y1={padTop}
            y2={padTop + chartH}
            stroke="#7C5CFA"
            strokeOpacity="0.25"
            strokeDasharray="3 4"
            strokeWidth="1.5"
          />
        )}

        {/* Nodes & Hit Targets */}
        {blockedPts.map((pt, idx) => {
          const isFocus = idx === activeIdx;
          return (
            <g key={pt.point.label + idx}>
              {isFocus && (
                <circle cx={pt.x} cy={pt.y} r="10" fill="#7C5CFA" fillOpacity="0.2" />
              )}
              <circle
                cx={pt.x}
                cy={pt.y}
                r={isFocus ? 5.5 : 3.5}
                fill={isFocus ? "#7C5CFA" : "#38BDF8"}
                stroke="#FFFFFF"
                strokeWidth={isFocus ? 2.6 : 1.8}
              />
              <text
                x={pt.x}
                y={height - 8}
                textAnchor="middle"
                fontSize="11"
                fontWeight={isFocus ? "700" : "600"}
                fill={isFocus ? "var(--text-primary)" : "var(--text-secondary)"}
              >
                {pt.point.label}
              </text>
              <rect
                x={pt.x - 20}
                y={padTop - 10}
                width="40"
                height={chartH + 28}
                fill="transparent"
                style={{ cursor: "pointer" }}
                onMouseEnter={() => setHoverIdx(idx)}
              />
            </g>
          );
        })}
      </svg>

      {/* Floating Clay Pill Tooltip */}
      {activePt && (
        <div
          style={{
            position: "absolute",
            left: `${Math.min(Math.max((activePt.x / width) * 100, 14), 84)}%`,
            top: `${Math.max((activePt.y / height) * 100 - 14, 2)}%`,
            transform: "translate(-50%, -100%)",
            background: "var(--tooltip-bg)",
            border: "1px solid var(--card-border)",
            boxShadow: "var(--tile-shadow)",
            borderRadius: "999px",
            padding: "5px 12px",
            fontSize: "11.5px",
            fontWeight: 700,
            color: "var(--text-primary)",
            whiteSpace: "nowrap",
            pointerEvents: "none",
          }}
        >
          <span className="tabular">
            {activePt.point.blocked} blocked
            {activePt.point.blocked === maxBlocked && activePt.point.blocked > 0 ? " (Max)" : ""}
          </span>
          {showTotal && (
            <span style={{ color: "var(--text-secondary)", marginLeft: 6 }} className="tabular">
              · {activePt.point.total} total
            </span>
          )}
        </div>
      )}
    </div>
  );
};
