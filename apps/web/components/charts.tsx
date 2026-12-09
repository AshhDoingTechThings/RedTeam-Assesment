"use client";
// Charts follow the data-viz method: one validated hue (#338ced on the #0f172a surface) for single-series
// magnitude, category names on the axis (identity never colour-alone), selective direct labels, recessive grid,
// hover tooltips, and a table view for every chart.
import { useState } from "react";
import { Area, AreaChart, Bar, BarChart, CartesianGrid, LabelList, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { Card, CardHeader, Empty, Table, Td, Th, Tr } from "./ui";

const SERIES = "#338ced";
const GRID = "#1e2a44";
const AXIS = "#6b7a96";
const TEXT = "#a3b1c9";

function TooltipBox({ active, payload, label, unit }: { active?: boolean; payload?: { value: number }[]; label?: string; unit: string }) {
  if (!active || !payload?.length) return null;
  return (
    <div className="rounded-md border border-line-strong bg-panel px-2.5 py-1.5 text-[12px] shadow-xl">
      <p className="text-ink-3">{label}</p>
      <p className="font-medium text-ink tabular-nums">{payload[0].value} {unit}</p>
    </div>
  );
}

export function ChartCard({ title, subtitle, rows, columns, children, empty }: {
  title: string; subtitle?: string; rows: (string | number)[][]; columns: string[]; children: React.ReactNode; empty?: boolean;
}) {
  const [table, setTable] = useState(false);
  return (
    <Card>
      <CardHeader title={title} subtitle={subtitle} actions={
        <button onClick={() => setTable(!table)} className="text-[11px] text-ink-3 hover:text-ink" aria-pressed={table}>
          {table ? "Chart view" : "Table view"}
        </button>} />
      <div className="p-3">
        {empty ? <Empty title="No data yet">Results appear after an assessment completes.</Empty> : table ? (
          <Table>
            <thead><tr>{columns.map((c) => <Th key={c}>{c}</Th>)}</tr></thead>
            <tbody>{rows.map((r, i) => <Tr key={i}>{r.map((v, j) => <Td key={j} className={j > 0 ? "tabular-nums" : ""}>{v}</Td>)}</Tr>)}</tbody>
          </Table>
        ) : children}
      </div>
    </Card>
  );
}

/** Horizontal bars for magnitude per named category (single series). */
export function BarList({ data, unit = "findings", height }: { data: { name: string; value: number }[]; unit?: string; height?: number }) {
  const h = height ?? Math.max(120, data.length * 30 + 20);
  return (
    <ResponsiveContainer width="100%" height={h}>
      <BarChart data={data} layout="vertical" margin={{ top: 4, right: 36, bottom: 4, left: 8 }} barCategoryGap={6}>
        <CartesianGrid horizontal={false} stroke={GRID} strokeDasharray="0" />
        <XAxis type="number" allowDecimals={false} tick={{ fill: AXIS, fontSize: 11 }} axisLine={false} tickLine={false} />
        <YAxis type="category" dataKey="name" width={150} tick={{ fill: TEXT, fontSize: 11.5 }} axisLine={false} tickLine={false} />
        <Tooltip cursor={{ fill: "#ffffff08" }} content={<TooltipBox unit={unit} />} />
        <Bar dataKey="value" fill={SERIES} radius={[0, 4, 4, 0]} maxBarSize={18} isAnimationActive={false}>
          <LabelList dataKey="value" position="right" fill={TEXT} fontSize={11} />
        </Bar>
      </BarChart>
    </ResponsiveContainer>
  );
}

/** Single-series change over time with a crosshair tooltip. */
export function TrendArea({ data, unit = "new findings" }: { data: { date: string; value: number }[]; unit?: string }) {
  return (
    <ResponsiveContainer width="100%" height={180}>
      <AreaChart data={data} margin={{ top: 8, right: 12, bottom: 0, left: -18 }}>
        <defs>
          <linearGradient id="trendFill" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor={SERIES} stopOpacity={0.35} />
            <stop offset="100%" stopColor={SERIES} stopOpacity={0.02} />
          </linearGradient>
        </defs>
        <CartesianGrid vertical={false} stroke={GRID} />
        <XAxis dataKey="date" tick={{ fill: AXIS, fontSize: 10.5 }} axisLine={false} tickLine={false} minTickGap={24}
          tickFormatter={(d: string) => d.slice(5)} />
        <YAxis allowDecimals={false} tick={{ fill: AXIS, fontSize: 10.5 }} axisLine={false} tickLine={false} />
        <Tooltip cursor={{ stroke: AXIS, strokeDasharray: "3 3" }} content={<TooltipBox unit={unit} />} />
        <Area type="monotone" dataKey="value" stroke={SERIES} strokeWidth={2} fill="url(#trendFill)" isAnimationActive={false}
          activeDot={{ r: 4, stroke: "#0f172a", strokeWidth: 2 }} />
      </AreaChart>
    </ResponsiveContainer>
  );
}
