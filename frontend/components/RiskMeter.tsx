'use client'

import { useEffect, useState } from 'react'

interface RiskMeterProps {
  score: number
  risk: 'clean' | 'suspicious' | 'malicious'
}

const RISK_COLORS = {
  clean: '#10b981', // Tailwind emerald-500
  suspicious: '#f59e0b', // Tailwind amber-500
  malicious: '#ef4444', // Tailwind red-500
}

export default function RiskMeter({ score, risk }: RiskMeterProps) {
  const [animatedScore, setAnimatedScore] = useState(0)

  useEffect(() => {
    const timer = setTimeout(() => {
      let current = 0
      const interval = setInterval(() => {
        current += 2
        if (current >= score) {
          setAnimatedScore(score)
          clearInterval(interval)
        } else {
          setAnimatedScore(current)
        }
      }, 16)
      return () => clearInterval(interval)
    }, 200)
    return () => clearTimeout(timer)
  }, [score])

  const radius = 54
  const circumference = 2 * Math.PI * radius
  const strokeDashoffset = circumference - (animatedScore / 100) * circumference
  const color = RISK_COLORS[risk]

  return (
    <div className="flex flex-col items-center gap-4 animate-fade-in">
      <div className="relative w-[140px] h-[140px] flex items-center justify-center">
        {/* Intense background glow for malicious */}
        {risk === 'malicious' && (
          <div className="absolute inset-0 opacity-20">
            <div 
              className="absolute inset-0 rounded-full animate-pulse-glow blur-2xl"
              style={{ background: color }}
            />
          </div>
        )}
        
        {/* Subtle background glow for others */}
        {risk !== 'malicious' && (
          <div 
            className="absolute inset-0 rounded-full opacity-10 blur-xl transition-all duration-1000"
            style={{ background: color }}
          />
        )}

        <svg width="140" height="140" viewBox="0 0 140 140" className="-rotate-90">
          {/* Background track */}
          <circle
            cx="70" cy="70" r={radius}
            fill="none"
            className="stroke-slate-800/60"
            strokeWidth="8"
          />
          {/* Progress arc */}
          <circle
            cx="70" cy="70" r={radius}
            fill="none"
            stroke={color}
            strokeWidth="8"
            strokeLinecap="round"
            strokeDasharray={circumference}
            strokeDashoffset={strokeDashoffset}
            className="transition-all duration-75 ease-linear"
            style={{ 
              filter: `drop-shadow(0 0 8px ${color}80)` 
            }}
          />
        </svg>

        {/* Score text */}
        <div className="absolute inset-0 flex flex-col items-center justify-center">
          <span 
            className="font-mono text-4xl font-bold tracking-tight text-white"
            style={{ textShadow: `0 0 15px ${color}` }}
          >
            {animatedScore}
          </span>
          <span className="text-[10px] text-slate-400 font-medium tracking-[0.2em] mt-1">
            SCORE
          </span>
        </div>
      </div>

      {/* Risk label */}
      <div 
        className="px-4 py-1.5 rounded-full font-mono text-xs font-bold tracking-widest backdrop-blur-md transition-all duration-500"
        style={{ 
          background: `${color}15`,
          border: `1px solid ${color}40`,
          color: color,
          boxShadow: `0 0 20px ${color}10`
        }}
      >
        {risk.toUpperCase()}
      </div>
    </div>
  )
}
