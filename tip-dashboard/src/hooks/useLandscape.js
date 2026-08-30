import { useQuery } from '@tanstack/react-query'
import {
  getLandscapePanel,
  getLandscapeCVEs,
  getLandscapeIOCs,
  getLandscapeActors,
  getLandscapeTechniques,
  getThreatLandscape,
} from '../api/endpoints'

export function useLandscapePanel() {
  return useQuery({
    queryKey: ['landscape-panel'],
    queryFn: getLandscapePanel,
    refetchInterval: 30_000,
  })
}

export function useLandscape(params = {}) {
  return useQuery({
    queryKey: ['landscape', params],
    queryFn: () => getThreatLandscape(params),
    refetchInterval: 30_000,
  })
}

export function useLandscapeCVEs(params = {}) {
  return useQuery({
    queryKey: ['landscape-cves', params],
    queryFn: () => getLandscapeCVEs(params),
    refetchInterval: 30_000,
  })
}

export function useLandscapeIOCs(params = {}) {
  return useQuery({
    queryKey: ['landscape-iocs', params],
    queryFn: () => getLandscapeIOCs(params),
    refetchInterval: 30_000,
  })
}

export function useLandscapeActors(params = {}) {
  return useQuery({
    queryKey: ['landscape-actors', params],
    queryFn: () => getLandscapeActors(params),
    refetchInterval: 60_000,
  })
}

export function useLandscapeTechniques(params = {}) {
  return useQuery({
    queryKey: ['landscape-techniques', params],
    queryFn: () => getLandscapeTechniques(params),
    refetchInterval: 60_000,
  })
}
