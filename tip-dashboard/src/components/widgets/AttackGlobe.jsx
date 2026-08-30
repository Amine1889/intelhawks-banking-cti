import { useEffect, useRef, useState } from 'react'
import * as THREE from 'three'
import client from '../../api/client'
import worldBorders from './world-borders.geo.json'

const SEVERITY_COLORS = {
  CRITICAL: 0xef4444,
  HIGH: 0xf97316,
  MEDIUM: 0xeab308,
  LOW: 0x22c55e,
}

const SEVERITY_HEX = {
  CRITICAL: '#ef4444',
  HIGH: '#f97316',
  MEDIUM: '#eab308',
  LOW: '#22c55e',
}

const COUNTRY_COORDS = {
  RU: [55.75, 37.62], CN: [39.9, 116.4], US: [37.09, -95.71],
  NL: [52.37, 4.90], DE: [51.17, 10.45], GB: [55.38, -3.44],
  FR: [46.23, 2.21], UA: [48.38, 31.17], IR: [32.43, 53.69],
  KP: [40.34, 127.51], BR: [-14.24, -51.93], IN: [20.59, 78.96],
  SG: [1.35, 103.82], AU: [-25.27, 133.78], JP: [36.20, 138.25],
  NG: [9.08, 8.68], AE: [23.42, 53.85], SA: [23.89, 45.08],
  TR: [38.96, 35.24], PL: [51.92, 19.15], RO: [45.94, 24.97],
  TN: [33.89, 9.54], DZ: [28.03, 1.66], MA: [31.79, -7.09],
  EG: [26.82, 30.80], PK: [30.37, 69.34], BD: [23.68, 90.35],
  VN: [14.06, 108.28], ID: [-0.79, 113.92], PH: [12.88, 121.77],
  IT: [41.87, 12.57], ES: [40.46, -3.75], PT: [39.40, -8.22],
  SE: [60.13, 18.64], NO: [60.47, 8.47], FI: [61.92, 25.75],
  HU: [47.16, 19.50], CZ: [49.82, 15.47], BY: [53.71, 27.95],
  default: [20.0, 0.0],
}

// Tunis / SOC HQ
const TARGET = { lat: 33.89, lon: 9.54 }

function latLonToVec3(lat, lon, r) {
  const phi = (90 - lat) * Math.PI / 180
  const theta = (lon + 180) * Math.PI / 180

  return new THREE.Vector3(
    -r * Math.sin(phi) * Math.cos(theta),
    r * Math.cos(phi),
    r * Math.sin(phi) * Math.sin(theta)
  )
}

function makeLatLonFaceCamera(lat, lon) {
  const surfacePoint = latLonToVec3(lat, lon, 1).normalize()
  const cameraFacing = new THREE.Vector3(0, 0, 1)
  return new THREE.Quaternion().setFromUnitVectors(surfacePoint, cameraFacing)
}

function addCountryBorders(group, geojson, radius) {
  const borderMaterial = new THREE.LineBasicMaterial({
    color: 0x36527a,
    transparent: true,
    opacity: 0.8,
  })

  geojson.features.forEach((feature) => {
    const geometry = feature.geometry
    if (!geometry) return

    const polygons =
      geometry.type === 'Polygon'
        ? [geometry.coordinates]
        : geometry.type === 'MultiPolygon'
          ? geometry.coordinates
          : []

    polygons.forEach((polygon) => {
      polygon.forEach((ring) => {
        const points = ring.map(([lon, lat]) =>
          latLonToVec3(lat, lon, radius + 0.003)
        )

        if (points.length < 2) return

        const line = new THREE.Line(
          new THREE.BufferGeometry().setFromPoints(points),
          borderMaterial
        )

        group.add(line)
      })
    })
  })
}

export default function AttackGlobe() {
  const mountRef = useRef(null)
  const [attacks, setAttacks] = useState([])
  const [hovered, setHovered] = useState(null)
  const [counts, setCounts] = useState({})

  useEffect(() => {
    client.get('/api/v1/incidents', {
      params: { limit: 50, time_range: '7days' },
    })
      .then((res) => {
        const items = res.data?.incidents || res.data?.data || res.data || []

        const mapped = items.map((inc) => {
          const country = inc.country || inc.src_country || 'unknown'
          const coords = COUNTRY_COORDS[country] || COUNTRY_COORDS.default

          return {
            lat: inc.src_lat != null ? inc.src_lat : coords[0],
            lon: inc.src_lon != null ? inc.src_lon : coords[1],
            city: inc.city || inc.src_city || country,
            country,
            severity: (inc.severity || 'MEDIUM').toUpperCase(),
            score: inc.threat_score || inc.score || 0,
            type: inc.description || inc.title || inc.event_type || 'Alert',
            ip: inc.source_ip || inc.src_ip || '',
            id: inc.id,
          }
        }).filter((a) => a.lat != null && a.lon != null)

        setAttacks(mapped)

        const c = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 }
        mapped.forEach((a) => {
          if (c[a.severity] !== undefined) c[a.severity]++
        })
        setCounts(c)
      })
      .catch(() => {})
  }, [])

  useEffect(() => {
    if (!mountRef.current || attacks.length === 0) return

    const el = mountRef.current
    const W = el.clientWidth
    const H = Math.min(W * 0.60, 500)

    const renderer = new THREE.WebGLRenderer({ antialias: true, alpha: false })
    renderer.setSize(W, H)
    renderer.setPixelRatio(Math.min(window.devicePixelRatio, 2))
    renderer.setClearColor(0x060d1a, 1)
    el.appendChild(renderer.domElement)

    const scene = new THREE.Scene()
    const camera = new THREE.PerspectiveCamera(42, W / H, 0.1, 1000)
    camera.position.set(0, 0, 2.8)

    scene.add(new THREE.AmbientLight(0x334466, 1.2))
    const dir = new THREE.DirectionalLight(0x6699ff, 0.8)
    dir.position.set(5, 3, 5)
    scene.add(dir)

    const R = 1.0

    const dragGroup = new THREE.Group()
    scene.add(dragGroup)

    const group = new THREE.Group()
    dragGroup.add(group)

    const baseOrientation = makeLatLonFaceCamera(TARGET.lat, TARGET.lon)
    group.quaternion.copy(baseOrientation)

    group.add(
      new THREE.Mesh(
        new THREE.SphereGeometry(R, 64, 64),
        new THREE.MeshPhongMaterial({
          color: 0x0a1628,
          shininess: 15,
          specular: 0x223366,
        })
      )
    )

    addCountryBorders(group, worldBorders, R)

    group.add(
      new THREE.Mesh(
        new THREE.SphereGeometry(R + 0.001, 36, 18),
        new THREE.MeshBasicMaterial({
          color: 0x1a2a4a,
          wireframe: true,
          transparent: true,
          opacity: 0.18,
        })
      )
    )

    group.add(
      new THREE.Mesh(
        new THREE.SphereGeometry(R + 0.01, 64, 64),
        new THREE.MeshBasicMaterial({
          color: 0x0d2040,
          transparent: true,
          opacity: 0.18,
          side: THREE.BackSide,
        })
      )
    )

    const tgtPos = latLonToVec3(TARGET.lat, TARGET.lon, R)

    const tgtMesh = new THREE.Mesh(
      new THREE.SphereGeometry(0.022, 14, 14),
      new THREE.MeshBasicMaterial({ color: 0x3b82f6 })
    )
    tgtMesh.position.copy(tgtPos)
    group.add(tgtMesh)

    const tgtRing = new THREE.Mesh(
      new THREE.RingGeometry(0.028, 0.042, 24),
      new THREE.MeshBasicMaterial({
        color: 0x3b82f6,
        transparent: true,
        opacity: 0.6,
        side: THREE.DoubleSide,
      })
    )
    tgtRing.position.copy(tgtPos.clone().multiplyScalar(1.002))
    tgtRing.lookAt(tgtPos.clone().multiplyScalar(2))
    group.add(tgtRing)

    const pulseRings = []
    const dotMeshes = []

    attacks.forEach((a) => {
      const col = SEVERITY_COLORS[a.severity] || SEVERITY_COLORS.MEDIUM
      const size =
        a.severity === 'CRITICAL' ? 0.018
          : a.severity === 'HIGH' ? 0.014
            : a.severity === 'MEDIUM' ? 0.011
              : 0.008

      const pos = latLonToVec3(a.lat, a.lon, R)

      const dot = new THREE.Mesh(
        new THREE.SphereGeometry(size, 12, 12),
        new THREE.MeshBasicMaterial({ color: col })
      )
      dot.position.copy(pos)
      dot.userData = a
      group.add(dot)
      dotMeshes.push(dot)

      const ring = new THREE.Mesh(
        new THREE.RingGeometry(size * 1.6, size * 2.6, 20),
        new THREE.MeshBasicMaterial({
          color: col,
          transparent: true,
          opacity: 0.5,
          side: THREE.DoubleSide,
        })
      )
      ring.position.copy(pos.clone().multiplyScalar(1.002))
      ring.lookAt(pos.clone().multiplyScalar(2))
      group.add(ring)
      pulseRings.push({ mesh: ring, phase: Math.random() * Math.PI * 2 })

      if (a.severity === 'CRITICAL' || a.severity === 'HIGH') {
        const from = pos.clone()
        const to = tgtPos.clone()
        const mid = from.clone().add(to).multiplyScalar(0.5)
        mid.normalize().multiplyScalar(R + 0.28 + Math.random() * 0.12)

        const pts = []
        for (let i = 0; i <= 30; i++) {
          const t = i / 30
          pts.push(
            new THREE.Vector3(
              (1 - t) * (1 - t) * from.x + 2 * (1 - t) * t * mid.x + t * t * to.x,
              (1 - t) * (1 - t) * from.y + 2 * (1 - t) * t * mid.y + t * t * to.y,
              (1 - t) * (1 - t) * from.z + 2 * (1 - t) * t * mid.z + t * t * to.z
            )
          )
        }

        group.add(
          new THREE.Line(
            new THREE.BufferGeometry().setFromPoints(pts),
            new THREE.LineBasicMaterial({
              color: col,
              transparent: true,
              opacity: 0.55,
            })
          )
        )
      }
    })

    const raycaster = new THREE.Raycaster()
    const mouse = new THREE.Vector2()

    let rotY = 0
    let rotX = -0.08
    let autoSpin = true
    let isDragging = false
    let prevMouse = { x: 0, y: 0 }

    const MAX_TILT = 0.35
    const SPIN_SPEED = 0.0035
    const DRAG_SPEED_Y = 0.005
    const DRAG_SPEED_X = 0.003

    const canvas = renderer.domElement
    canvas.style.cursor = 'grab'

    const onMouseDown = (e) => {
      isDragging = true
      autoSpin = false
      canvas.style.cursor = 'grabbing'
      prevMouse = { x: e.clientX, y: e.clientY }
    }

    const onMouseUp = () => {
      isDragging = false
      autoSpin = true
      canvas.style.cursor = 'grab'
    }

    const onMouseLeave = () => {
      isDragging = false
      autoSpin = true
      canvas.style.cursor = 'grab'
      setHovered(null)
    }

    const onMouseMove = (e) => {
      const rect = canvas.getBoundingClientRect()
      mouse.x = ((e.clientX - rect.left) / rect.width) * 2 - 1
      mouse.y = -((e.clientY - rect.top) / rect.height) * 2 + 1

      if (isDragging) {
        const dx = e.clientX - prevMouse.x
        const dy = e.clientY - prevMouse.y

        rotY += dx * DRAG_SPEED_Y
        rotX += dy * DRAG_SPEED_X
        rotX = Math.max(-MAX_TILT, Math.min(MAX_TILT, rotX))

        prevMouse = { x: e.clientX, y: e.clientY }
        return
      }

      raycaster.setFromCamera(mouse, camera)
      const hits = raycaster.intersectObjects(dotMeshes)

      if (hits.length > 0) {
        canvas.style.cursor = 'pointer'
        setHovered(hits[0].object.userData)
      } else {
        canvas.style.cursor = 'grab'
        setHovered(null)
      }
    }

    canvas.addEventListener('mousedown', onMouseDown)
    window.addEventListener('mouseup', onMouseUp)
    canvas.addEventListener('mouseleave', onMouseLeave)
    canvas.addEventListener('mousemove', onMouseMove)

    let frameId
    let t = 0

    const animate = () => {
      frameId = requestAnimationFrame(animate)
      t += 0.016

      if (autoSpin) rotY += SPIN_SPEED

      dragGroup.rotation.order = 'YXZ'
      dragGroup.rotation.y = rotY
      dragGroup.rotation.x = rotX
      dragGroup.rotation.z = 0

      pulseRings.forEach((r) => {
        const s = 1 + 0.45 * Math.sin(t * 2.5 + r.phase)
        r.mesh.scale.setScalar(s)
        r.mesh.material.opacity = 0.5 - 0.28 * Math.abs(Math.sin(t * 2.5 + r.phase))
      })

      const ts = 1 + 0.5 * Math.sin(t * 2)
      tgtRing.scale.setScalar(ts)
      tgtRing.material.opacity = 0.6 - 0.35 * Math.abs(Math.sin(t * 2))

      renderer.render(scene, camera)
    }

    animate()

    const onResize = () => {
      const nW = el.clientWidth
      const nH = Math.min(nW * 0.60, 500)
      renderer.setSize(nW, nH)
      camera.aspect = nW / nH
      camera.updateProjectionMatrix()
    }

    window.addEventListener('resize', onResize)

    return () => {
      cancelAnimationFrame(frameId)
      window.removeEventListener('resize', onResize)
      window.removeEventListener('mouseup', onMouseUp)
      canvas.removeEventListener('mousedown', onMouseDown)
      canvas.removeEventListener('mouseleave', onMouseLeave)
      canvas.removeEventListener('mousemove', onMouseMove)

      renderer.dispose()

      if (el.contains(renderer.domElement)) {
        el.removeChild(renderer.domElement)
      }
    }
  }, [attacks])

  return (
    <div
      style={{
        background: '#060a14',
        border: '0.5px solid rgba(255,255,255,0.08)',
        borderRadius: 10,
        overflow: 'hidden',
        marginBottom: 0,
      }}
    >
      <div
        style={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          padding: '10px 16px',
          borderBottom: '0.5px solid rgba(255,255,255,0.06)',
          background: 'rgba(255,255,255,0.02)',
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
          <div
            style={{
              width: 7,
              height: 7,
              borderRadius: '50%',
              background: '#22c55e',
              boxShadow: '0 0 6px #22c55e',
              animation: 'pulse 2s infinite',
            }}
          />
          <span style={{ fontSize: 13, fontWeight: 500, color: '#e2e8f0' }}>
            Global attack origin map
          </span>
          <span style={{ fontSize: 11, color: '#64748b' }}>
            Last 7 days · {attacks.length} active incidents
          </span>
        </div>

        <div style={{ display: 'flex', gap: 5, alignItems: 'center', flexWrap: 'wrap' }}>
          {Object.entries(counts).map(([sev, n]) =>
            n > 0 ? (
              <span
                key={sev}
                style={{
                  fontSize: 10,
                  padding: '2px 7px',
                  borderRadius: 4,
                  fontWeight: 600,
                  color: SEVERITY_HEX[sev],
                  background: `${SEVERITY_HEX[sev]}1a`,
                  border: `0.5px solid ${SEVERITY_HEX[sev]}44`,
                  fontFamily: 'monospace',
                }}
              >
                {sev} {n}
              </span>
            ) : null
          )}
        </div>
      </div>

      <div style={{ position: 'relative', background: '#060d1a' }}>
        <div ref={mountRef} style={{ width: '100%' }} />

        <div
          style={{
            position: 'absolute',
            bottom: 14,
            left: 16,
            display: 'flex',
            flexDirection: 'column',
            gap: 5,
            pointerEvents: 'none',
          }}
        >
          {Object.entries(SEVERITY_HEX).map(([sev, col]) => (
            <div
              key={sev}
              style={{
                display: 'flex',
                alignItems: 'center',
                gap: 7,
                fontSize: 11,
                color: '#8899bb',
                fontFamily: 'monospace',
              }}
            >
              <div
                style={{
                  width: 9,
                  height: 9,
                  borderRadius: '50%',
                  background: col,
                  flexShrink: 0,
                }}
              />
              {sev}
            </div>
          ))}

          <div
            style={{
              display: 'flex',
              alignItems: 'center',
              gap: 7,
              fontSize: 11,
              color: '#8899bb',
              fontFamily: 'monospace',
              marginTop: 4,
            }}
          >
            <div
              style={{
                width: 9,
                height: 9,
                borderRadius: '50%',
                background: '#3b82f6',
                flexShrink: 0,
              }}
            />
            TUNIS / YOUR NETWORK
          </div>
        </div>

        {hovered && (
          <div
            style={{
              position: 'absolute',
              top: 16,
              right: 16,
              minWidth: 220,
              maxWidth: 280,
              background: 'rgba(7,12,22,0.92)',
              border: '1px solid rgba(255,255,255,0.08)',
              borderRadius: 10,
              padding: '10px 12px',
              color: '#e2e8f0',
              boxShadow: '0 10px 30px rgba(0,0,0,0.35)',
              backdropFilter: 'blur(8px)',
            }}
          >
            <div style={{ fontSize: 12, fontWeight: 700, marginBottom: 6 }}>
              {hovered.city || 'Unknown city'}
            </div>
            <div style={{ fontSize: 11, color: '#94a3b8', marginBottom: 4 }}>
              Country: {hovered.country}
            </div>
            <div style={{ fontSize: 11, color: '#94a3b8', marginBottom: 4 }}>
              Type: {hovered.type}
            </div>
            <div style={{ fontSize: 11, color: '#94a3b8', marginBottom: 4 }}>
              IP: {hovered.ip || 'N/A'}
            </div>
            <div style={{ fontSize: 11, color: '#94a3b8', marginBottom: 6 }}>
              Score: {hovered.score}
            </div>
            <span
              style={{
                fontSize: 10,
                padding: '3px 8px',
                borderRadius: 999,
                fontWeight: 700,
                color: SEVERITY_HEX[hovered.severity] || SEVERITY_HEX.MEDIUM,
                background: `${SEVERITY_HEX[hovered.severity] || SEVERITY_HEX.MEDIUM}1a`,
                border: `1px solid ${(SEVERITY_HEX[hovered.severity] || SEVERITY_HEX.MEDIUM)}44`,
                fontFamily: 'monospace',
              }}
            >
              {hovered.severity}
            </span>
          </div>
        )}

        <div
          style={{
            position: 'absolute',
            bottom: 14,
            right: 16,
            fontSize: 10,
            color: '#334155',
            fontFamily: 'monospace',
            pointerEvents: 'none',
          }}
        >
          click + drag to rotate
        </div>
      </div>
    </div>
  )
}