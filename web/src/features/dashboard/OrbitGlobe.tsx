import { useEffect, useId, useRef } from 'react'
import land from '../../themes/orbit/land.json'
import type { DesignDashboardProps } from './designModel'

// Land crossings at 0.54° intervals, derived from Natural Earth via world-atlas@2 land-110m.
const rad = Math.PI / 180
const cx = 455,
  cy = 374,
  radius = 319,
  tilt = 12 * rad,
  roll = -0.15

function project(lon: number, lat: number) {
  const phi = lat * rad
  const lambda = (lon - 101) * rad
  const x = Math.cos(phi) * Math.sin(lambda)
  const y = Math.cos(phi) * Math.cos(lambda) * Math.sin(tilt) - Math.sin(phi) * Math.cos(tilt)
  const z = Math.cos(phi) * Math.cos(lambda) * Math.cos(tilt) + Math.sin(phi) * Math.sin(tilt)
  return [
    cx + radius * (x * Math.cos(roll) - y * Math.sin(roll)),
    cy + radius * (y * Math.cos(roll) + x * Math.sin(roll)),
    z,
  ]
}

function draw(canvas: HTMLCanvasElement, dark: boolean) {
  const dpr = Math.min(2.5, Math.max(1.4, window.devicePixelRatio))
  canvas.width = 910 * dpr
  canvas.height = 700 * dpr
  const context = canvas.getContext('2d')
  if (!context) return
  const ctx = context
  ctx.scale(dpr, dpr)
  let seed = 385661
  const rnd = () => (seed = (seed * 16807) % 2147483647) / 2147483647
  function glow(x: number, y: number, r: number, stops: [number, string][]) {
    const g = ctx.createRadialGradient(x, y, 0, x, y, r)
    for (const [k, color] of stops) g.addColorStop(k, color)
    ctx.fillStyle = g
    ctx.fillRect(x - r, y - r, 2 * r, 2 * r)
  }
  function disc(x: number, y: number, r: number) {
    ctx.beginPath()
    ctx.arc(x, y, r, 0, 2 * Math.PI)
    ctx.fill()
  }
  if (dark)
    glow(cx, cy, radius * 1.52, [
      [0, '#07284a'],
      [0.65, '#004fbb70'],
      [0.76, '#0449a52a'],
      [1, '#00306800'],
    ])
  if (!dark)
    glow(cx, cy, radius + 61, [
      [0, '#73b7fb29'],
      [0.84, '#80beff60'],
      [0.88, '#83bcff24'],
      [1, '#94cff900'],
    ])
  else
    glow(cx, cy, radius + 61, [
      [0, '#167ada00'],
      [0.84, '#387fff78'],
      [0.88, '#356beb38'],
      [1, '#0078a500'],
    ])
  for (let i = 0; i < 710; i++) {
    ctx.fillStyle = `rgb(${dark ? '150 211 255' : '31 122 255'} / ${rnd() ** 2 * 0.78})`
    disc(rnd() * 910, rnd() * 550, rnd() ** 2 * 0.95 + 0.2)
  }
  ctx.save()
  ctx.translate(cx, cy)
  ctx.rotate(0.48)
  for (const r of [radius + 34, radius + 68]) {
    ctx.beginPath()
    ctx.arc(0, 0, r, -Math.PI, Math.PI)
    ctx.strokeStyle = '#74bfff35'
    ctx.lineWidth = 0.65
    ctx.setLineDash(r === radius + 34 ? [1, 5] : [])
    ctx.stroke()
  }
  ctx.restore()
  ctx.save()
  ctx.beginPath()
  ctx.arc(cx, cy, radius, 0, Math.PI * 2)
  ctx.clip()
  if (!dark) {
    glow(cx, cy, radius, [
      [0, '#fbfdff'],
      [0.69, '#e5f4ff'],
      [0.9, '#c7e7ff'],
      [0.974, '#81bcff'],
      [1, '#89cdff'],
    ])
    glow(cx - 122, cy - 282, radius, [
      [0, '#b2f6ffc2'],
      [1, '#30eeff00'],
    ])
  } else {
    glow(cx, cy, radius, [
      [0, '#061124'],
      [0.69, '#061833'],
      [0.9, '#062859'],
      [0.974, '#165ec0'],
      [0.997, '#298bff'],
      [1, '#93eaff'],
    ])
    glow(cx - 122, cy - 282, radius, [
      [0, '#09c9e980'],
      [1, '#026b8100'],
    ])
    glow(cx + 275, cy + 65, 249, [
      [0, '#511bb544'],
      [1, '#4037a600'],
    ])
  }
  for (let i = 0; i < 24; i++) {
    ctx.beginPath()
    let visible = false
    for (let k = -180; k <= 180; k++) {
      const [x, y, z] = i < 12 ? project(k, i * 15 - 90) : project(i * 15 + 10, k / 2)
      if (z > 0) {
        if (!visible) ctx.moveTo(x, y)
        else ctx.lineTo(x, y)
      }
      visible = z > 0
    }
    ctx.strokeStyle = '#53a8ff33'
    ctx.lineWidth = 0.6
    ctx.stroke()
  }
  land.forEach((edges, i) => {
    const lat = (i - 166) * 0.54,
      dx = 0.54 / Math.cos(rad * lat)
    let j = 0
    for (let lon = -180 + (i % 2) * dx * 0.5; lon < 180; lon += dx) {
      while (edges[j] <= lon) j++
      const [x, y, z] = project(lon, lat)
      if (z <= 0) continue
      if (j % 2 === 0) {
        if (rnd() > 0.48) continue
        ctx.fillStyle = dark ? '#237de55a' : '#4387ca31'
        disc(x, y, 0.45)
      } else {
        const light = Math.max(
          0.1,
          Math.min(
            0.98,
            0.37 + 0.43 * rnd() + 0.2 * Math.sin(x * 0.008) + 0.11 * Math.sin(x * 0.021 + y * 0.009),
          ),
        )
        ctx.fillStyle = dark
          ? `hsla(${187 + x * 0.034},99%,${56 + 13 * rnd()}%,${light})`
          : `hsla(${199 + x * 0.024},92%,${38 + 14 * rnd()}%,${light})`
        disc(x, y, 0.62 + (0.41 * rnd() + 0.11) * z)
      }
    }
  })
  ctx.restore()
  // Illuminated limb
  const g = ctx.createLinearGradient(185, 102, 716, 442)
  g.addColorStop(0, '#ccffff')
  g.addColorStop(0.6, '#75d4ff')
  g.addColorStop(1, dark ? '#4e6fff' : '#efffff')
  ctx.strokeStyle = g
  ctx.lineWidth = 1.25
  ctx.beginPath()
  ctx.arc(cx, cy, radius, 0, Math.PI * 2)
  ctx.stroke()
  glow(326, 82, 113, [
    [0, '#bcffff73'],
    [0.17, '#11f2ff28'],
    [1, '#03cef300'],
  ])
}

// The moving light trails are decoration, independent of the user's network.
// Only nodes with supplied geographic coordinates can add a marker or label.
const orbits = [
  'M55 455 C125 253 564 66 858 112',
  'M103 96 C341 40 712 215 852 466',
  'M26 338 C193 444 720 378 890 175',
  'M852 247 C799 60 220 24 82 324',
  'M176 510 C399 110 693 29 811 143',
  'M798 548 C570 155 399 68 100 208',
]

type Props = Pick<DesignDashboardProps, 'nodes' | 'open' | 'dark'>

function places(nodes: Props['nodes']) {
  const shown: { x: number; y: number; node: Props['nodes'][number] }[] = []
  for (const node of nodes) {
    const { latitude, longitude } = node
    if (typeof latitude !== 'number' || typeof longitude !== 'number'
      || !Number.isFinite(latitude) || !Number.isFinite(longitude)
      || Math.abs(latitude) > 90 || Math.abs(longitude) > 180) continue
    const [x, y, visible] = project(longitude, latitude)
    if (visible <= 0 || y > 440 || shown.some(p => Math.abs(p.x - x) < 190 && Math.abs(p.y - y) < 68)) continue
    shown.push({ x, y, node })
    if (shown.length === 4) break
  }
  return shown
}

export function OrbitGlobe({ nodes, open, dark }: Props) {
  const ref = useRef<HTMLCanvasElement>(null)
  const beam = useId()
  const flare = useId()
  const markers = places(nodes)
  useEffect(() => {
    if (ref.current) draw(ref.current, dark)
  }, [dark])

  return (
    <div className="orbit-globe">
      <canvas ref={ref} aria-hidden />
      <svg viewBox="0 0 910 700" aria-hidden>
        <defs>
          <linearGradient id={beam} x1="0%" y1="0%" x2="100%" y2="0%">
            <stop offset="0" stopColor={dark ? '#3197ff' : '#065ed9'} stopOpacity="0" />
            <stop offset=".5" stopColor={dark ? '#a8fcff' : '#1187ec'} />
            <stop offset="1" stopColor={dark ? '#008bfd' : '#0443b9'} stopOpacity="0" />
          </linearGradient>
          <radialGradient id={flare}>
            <stop offset="0" stopColor="#fff" />
            <stop offset=".18" stopColor="#c3fcff" />
            <stop offset=".4" stopColor="#00dbff" stopOpacity=".7" />
            <stop offset="1" stopColor="#00a2ff" stopOpacity="0" />
          </radialGradient>
        </defs>
        {orbits.map((path, i) => (
          <g key={path} className="orbit-route">
            <path d={path} fill="none" stroke={`url(#${beam})`} strokeOpacity={i < 3 ? .87 : .54}
              strokeWidth={i < 3 ? 1.35 : 1} />
            <g className="orbit-spark" style={{
              offsetPath: `path("${path}")`, animationDelay: `-${i * .812}s`,
              animationDuration: `${3.4 + i * .76}s`,
            }}>
              <circle r="9" fill={`url(#${flare})`} />
              <path d="M0 0L-33 .3L0 -1Z" fill={dark ? '#9af8ff' : '#168aff'} fillOpacity=".85" />
            </g>
          </g>
        ))}
        {markers.map(({ x, y, node }) => (
          <g key={node.id} transform={`translate(${x} ${y})`}>
            <circle r="26" fill={`url(#${flare})`} />
            <circle r="4.1" fill="#f3ffff" />
            <circle r="8.5" stroke={dark ? '#9efaff' : '#075ce2'} fill="none" />
            {node.online && <circle r="9" fill="none" stroke="#72f8ff" className="orbit-ripple" />}
          </g>
        ))}
      </svg>
      {markers.map(({ x, y, node }) => (
        <button key={node.id} type="button" className="orbit-place" title={node.name}
          data-side={x > 620 ? 'left' : 'right'}
          data-edge={x < 256 || x > 650 || y > 310 || undefined}
          style={{ left: x / 9.1 + '%', top: y / 7 + '%' }} onClick={() => open('node', node)}>
          <bdi>{node.city || node.name}</bdi>
          {node.latency != null && Number.isFinite(node.latency) && <span>{node.latency} ms</span>}
        </button>
      ))}
    </div>
  )
}
