import { useCallback, useEffect, useState } from 'react'
import { voiceGuardApi } from './api/client'
import { CallInspectorDrawer } from './components/CallInspectorDrawer'
import { SidebarLayout, type NavPage } from './components/SidebarLayout'
import { AnalyticsPage } from './pages/AnalyticsPage'
import { AuditDetailsPage } from './pages/AuditDetailsPage'
import { CallMonitoringPage } from './pages/CallMonitoringPage'
import { OverviewPage } from './pages/OverviewPage'
import { SystemHealthPage } from './pages/SystemHealthPage'
import { ViolationCenterPage } from './pages/ViolationCenterPage'

export default function App() {
  const [activePage, setActivePage] = useState<NavPage>('overview')
  const [inspectCallId, setInspectCallId] = useState<string | null>(null)
  const [refreshToken, setRefreshToken] = useState(0)
  const [apiHealthy, setApiHealthy] = useState<boolean | null>(null)
  const [activePolicyVersion, setActivePolicyVersion] = useState('')

  const probeHealth = useCallback(async () => {
    try {
      const h = await voiceGuardApi.getHealth()
      setApiHealthy(h.status === 'ok')
      setActivePolicyVersion(h.active_policy_version)
    } catch {
      setApiHealthy(false)
    }
  }, [])

  useEffect(() => {
    void probeHealth()
  }, [probeHealth, refreshToken])

  const triggerRefresh = () => {
    setRefreshToken((n) => n + 1)
  }

  return (
    <SidebarLayout
      activePage={activePage}
      onNavigate={setActivePage}
      activePolicyVersion={activePolicyVersion}
      apiHealthy={apiHealthy}
      onRefreshAll={triggerRefresh}
    >
      {activePage === 'overview' && (
        <OverviewPage
          refreshToken={refreshToken}
          onInspectCall={setInspectCallId}
          onNavigate={setActivePage}
          onDataMutated={triggerRefresh}
        />
      )}
      {activePage === 'calls' && (
        <CallMonitoringPage refreshToken={refreshToken} onInspectCall={setInspectCallId} />
      )}
      {activePage === 'violations' && (
        <ViolationCenterPage refreshToken={refreshToken} onInspectCall={setInspectCallId} />
      )}
      {activePage === 'audits' && <AuditDetailsPage refreshToken={refreshToken} />}
      {activePage === 'analytics' && <AnalyticsPage refreshToken={refreshToken} />}
      {activePage === 'health' && <SystemHealthPage refreshToken={refreshToken} />}

      <CallInspectorDrawer
        callId={inspectCallId}
        onClose={() => setInspectCallId(null)}
        onReprocessed={triggerRefresh}
      />
    </SidebarLayout>
  )
}

