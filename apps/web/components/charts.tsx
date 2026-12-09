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
