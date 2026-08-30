import { useQuery } from '@tanstack/react-query'
import {
  getIncidents,
  getIncident,
  getIncidentTimeline,
  getIncidentRecommendation,
  getRecentIncidents,
} from '../api/endpoints'

export function useIncidents(params = {}) {
  return useQuery({
    queryKey: ['incidents', params],
    queryFn: () => getIncidents(params),
    refetchInterval: 30_000,
  })
}

export function useRecentIncidents(limit = 5) {
  return useQuery({
    queryKey: ['incidents', 'recent', limit],
    queryFn: () => getRecentIncidents(limit),
    refetchInterval: 30_000,
  })
}

export function useIncident(id) {
  return useQuery({
    queryKey: ['incident', id],
    queryFn: () => getIncident(id),
    enabled: !!id,
    refetchInterval: 30_000,
  })
}

export function useIncidentTimeline(id) {
  return useQuery({
    queryKey: ['incident-timeline', id],
    queryFn: () => getIncidentTimeline(id),
    enabled: !!id,
  })
}

export function useIncidentRecommendation(id) {
  return useQuery({
    queryKey: ['incident-recommend', id],
    queryFn: () => getIncidentRecommendation(id),
    enabled: !!id,
  })
}
