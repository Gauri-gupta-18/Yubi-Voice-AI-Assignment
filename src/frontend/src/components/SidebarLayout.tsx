import type { ReactNode } from 'react'
import {
  Activity,
  BarChart3,
  FileCheck2,
  LayoutDashboard,
  Menu,
  PhoneCall,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  X,
} from 'lucide-react'
import { useState } from 'react'

export type NavPage =
  | 'overview'
  | 'calls'
  | 'violations'
  | 'audits'
  | 'analytics'
  | 'health'

const NAV_ITEMS: { id: NavPage; label: string; icon: typeof LayoutDashboard }[] = [
  { id: 'overview', label: 'Overview Dashboard', icon: LayoutDashboard },
  { id: 'calls', label: 'Call Monitoring', icon: PhoneCall },
  { id: 'violations', label: 'Violation Center', icon: ShieldAlert },
  { id: 'audits', label: 'Audit Details', icon: FileCheck2 },
  { id: 'analytics', label: 'Analytics', icon: BarChart3 },
  { id: 'health', label: 'System Health', icon: Activity },
]

interface SidebarLayoutProps {
  activePage: NavPage
  onNavigate: (page: NavPage) => void
  activePolicyVersion: string
  apiHealthy: boolean | null
  onRefreshAll: () => void
  children: ReactNode
}

export function SidebarLayout({
  activePage,
  onNavigate,
  activePolicyVersion,
  apiHealthy,
  onRefreshAll,
  children,
}: SidebarLayoutProps) {
  const [mobileOpen, setMobileOpen] = useState(false)

  const currentMeta = NAV_ITEMS.find((i) => i.id === activePage) ?? NAV_ITEMS[0]

  const navContent = (
    <div className="flex h-full flex-col justify-between">
      <div>
        <div className="flex items-center gap-3 border-b border-slate-800/80 px-5 py-5">
          <div className="flex h-9 w-9 items-center justify-center rounded-lg border border-cyan-500/30 bg-cyan-500/10 text-cyan-400">
            <ShieldCheck className="h-5 w-5" />
          </div>
          <div>
            <div className="text-sm font-bold tracking-tight text-white">AI VoiceGuard</div>
            <div className="font-mono text-[10px] uppercase tracking-wider text-slate-400">
              Safety & Invariants
            </div>
          </div>
        </div>

        <nav className="mt-4 space-y-1 px-3">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon
            const active = item.id === activePage
            return (
              <button
                key={item.id}
                onClick={() => {
                  onNavigate(item.id)
                  setMobileOpen(false)
                }}
                className={`flex w-full items-center gap-3 rounded-lg px-3 py-2.5 text-left text-sm font-medium transition ${
                  active
                    ? 'border border-cyan-500/30 bg-cyan-500/10 text-cyan-300'
                    : 'border border-transparent text-slate-400 hover:bg-slate-800/50 hover:text-slate-200'
                }`}
              >
                <Icon className={`h-4 w-4 ${active ? 'text-cyan-400' : 'text-slate-500'}`} />
                {item.label}
              </button>
            )
          })}
        </nav>
      </div>

      <div className="border-t border-slate-800/80 p-4">
        <div className="rounded-lg border border-slate-800 bg-obsidian-950/80 p-3 text-xs">
          <div className="flex items-center justify-between text-slate-400">
            <span>API Status</span>
            <span className="inline-flex items-center gap-1.5 font-mono text-[11px]">
              <span
                className={`h-2 w-2 rounded-full ${
                  apiHealthy === true
                    ? 'bg-emerald-400'
                    : apiHealthy === false
                      ? 'bg-rose-400'
                      : 'bg-slate-500'
                }`}
              />
              {apiHealthy === true ? 'ONLINE' : apiHealthy === false ? 'OFFLINE' : 'CHECKING'}
            </span>
          </div>
          <div className="mt-2 flex items-center justify-between text-slate-400">
            <span>Active Policy</span>
            <span className="font-mono text-[11px] font-semibold text-cyan-300">
              v{activePolicyVersion || '—'}
            </span>
          </div>
        </div>
      </div>
    </div>
  )

  return (
    <div className="flex min-h-screen bg-obsidian-950 text-slate-100">
      {/* Desktop Sidebar */}
      <aside className="hidden w-64 shrink-0 border-r border-slate-800/80 bg-obsidian-900 lg:block">
        {navContent}
      </aside>

      {/* Mobile Drawer */}
      {mobileOpen && (
        <div className="fixed inset-0 z-50 flex lg:hidden">
          <div className="fixed inset-0 bg-black/70" onClick={() => setMobileOpen(false)} />
          <aside className="relative z-10 w-64 border-r border-slate-800 bg-obsidian-900">
            <button
              onClick={() => setMobileOpen(false)}
              className="absolute right-3 top-4 rounded-lg p-1 text-slate-400 hover:bg-slate-800 hover:text-white"
            >
              <X className="h-5 w-5" />
            </button>
            {navContent}
          </aside>
        </div>
      )}

      {/* Main Content */}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-30 flex items-center justify-between border-b border-slate-800/80 bg-obsidian-950/90 px-4 py-3.5 backdrop-blur-md sm:px-6">
          <div className="flex items-center gap-3">
            <button
              onClick={() => setMobileOpen(true)}
              className="rounded-lg border border-slate-800 p-1.5 text-slate-300 hover:bg-slate-800 lg:hidden"
              aria-label="Open navigation"
            >
              <Menu className="h-5 w-5" />
            </button>
            <div>
              <h1 className="text-base font-semibold tracking-tight text-white sm:text-lg">
                {currentMeta.label}
              </h1>
              <p className="hidden text-xs text-slate-400 sm:block">
                Continuous deterministic policy auditing & safety invariant observability
              </p>
            </div>
          </div>

          <button
            onClick={onRefreshAll}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700/80 bg-obsidian-850 px-3 py-1.5 text-xs font-medium text-slate-200 transition hover:border-cyan-500/40 hover:text-cyan-300"
          >
            <RefreshCw className="h-3.5 w-3.5" />
            Refresh Telemetry
          </button>
        </header>

        <main className="mx-auto w-full max-w-[1440px] flex-1 p-4 sm:p-6">{children}</main>
      </div>
    </div>
  )
}

