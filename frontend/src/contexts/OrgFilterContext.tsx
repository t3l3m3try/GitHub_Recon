import { createContext, useContext, useState, useCallback, useEffect, useMemo, ReactNode } from 'react';
import { useQuery } from '@tanstack/react-query';
import { useAuth } from './AuthContext';
import { adminAPI, Organization } from '../lib/api';

/**
 * Lets a super admin narrow their otherwise-unscoped, all-organizations view
 * down to a single tenant. Everyone else is already pinned to their own org
 * by the backend, so this is a no-op for them (orgId is always '').
 */

interface OrgFilterContextValue {
  orgId: string; // '' = all organizations
  setOrgId: (orgId: string) => void;
  organizations: Organization[];
}

const OrgFilterContext = createContext<OrgFilterContextValue | null>(null);

const STORAGE_KEY = 'orgFilter';

/**
 * One cache entry for the organization list, shared by the header switcher,
 * the Domains and Findings pages, and the Admin console. Any page that creates,
 * renames or deletes an organization invalidates this key, so every dropdown
 * picks up the change, including organizations that have no domains yet.
 */
export const ORGANIZATIONS_QUERY_KEY = ['organizations'] as const;

export function OrgFilterProvider({ children }: { children: ReactNode }) {
  const { isSuperAdmin } = useAuth();
  const [orgId, setOrgIdState] = useState<string>(() => {
    try {
      return localStorage.getItem(STORAGE_KEY) || '';
    } catch {
      return '';
    }
  });

  const { data: organizations } = useQuery({
    queryKey: ORGANIZATIONS_QUERY_KEY,
    queryFn: async () => {
      const response = await adminAPI.getOrganizations();
      return response.data;
    },
    enabled: isSuperAdmin,
    staleTime: 60_000,
  });

  const setOrgId = useCallback((next: string) => {
    setOrgIdState(next);
    try {
      if (next) localStorage.setItem(STORAGE_KEY, next);
      else localStorage.removeItem(STORAGE_KEY);
    } catch {
      // Ignore storage errors (private browsing, quota, etc.)
    }
  }, []);

  // A remembered filter can point at an organization that has since been
  // deleted; fall back to "All Organizations" instead of an empty, unnamed view.
  useEffect(() => {
    if (orgId && organizations && !organizations.some(o => o.id === orgId)) {
      setOrgId('');
    }
  }, [orgId, organizations, setOrgId]);

  const value = useMemo<OrgFilterContextValue>(
    () => ({
      orgId: isSuperAdmin ? orgId : '',
      setOrgId,
      organizations: isSuperAdmin ? organizations ?? [] : [],
    }),
    [isSuperAdmin, orgId, setOrgId, organizations]
  );

  return <OrgFilterContext.Provider value={value}>{children}</OrgFilterContext.Provider>;
}

export function useOrgFilter(): OrgFilterContextValue {
  const ctx = useContext(OrgFilterContext);
  if (!ctx) throw new Error('useOrgFilter must be used inside an OrgFilterProvider');
  return ctx;
}
