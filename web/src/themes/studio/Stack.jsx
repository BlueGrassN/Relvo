import React from 'react'

// The illustration uses its own gradient on the top of the server stack.
function Ribbon({ fill }) {
  return (
    <g fill={fill}>
      <path d="M2 21 12 5a4 4 0 0 1 3.4-2H28c3.2 0 5 3.4 3.4 6L28 14.5H15L9.5 23a4 4 0 0 1-3.3 1.8H4c-2 0-3.2-2.1-2-3.8Z" />
      <path d="M15.6 18.2h11l5.2 8.3a2.2 2.2 0 0 1-1.9 3.4h-5.6a4 4 0 0 1-3.4-1.8Z" />
    </g>
  )
}

function Layer({ y, shade }) {
  return (
    <g transform={`translate(155 ${y})`}>
      <path
        d="M-91 0V22 Q-91 29-82 33L-13 69Q0 75 13 69L82 33Q91 29 91 21V0Z"
        fill={`url(#s-side${shade})`}
        stroke="#fff"
        strokeOpacity=".6"
      />
      <path
        d="M-90 21 Q-90 28-81 32L-13 67Q0 73 13 67L82 32Q90 28 90 21"
        stroke="white"
        strokeOpacity=".36"
        fill="none"
      />
      <path
        d="M-91 3Q-91 10-82 14L-13 50Q0 56 13 50L82 14Q91 10 91 3"
        stroke="white"
        strokeOpacity=".4"
        fill="none"
      />
      <path
        d="M-83 -10Q-101 0-83 10L-13 46Q0 52 13 46L83 10Q101 0 83-10L13-46Q0-52-13-46Z"
        fill={`url(#s-top${shade})`}
        stroke="white"
        strokeWidth="2"
      />
      <path
        d="M-79 -9Q-95 0-79 9L-12 43Q0 49 12 43L79 9Q95 0 79-9L12-43Q0-49-12-43Z"
        fill="none"
        stroke="#f4fcff"
        strokeOpacity=".55"
        strokeWidth="1"
      />
      <g transform="matrix(.88 .45 0 1 -77 24)">
        <rect width="36" height="5" x="0" y="-1" rx="2.5" fill="#683ccd" opacity=".38" />
        <rect width="35" height="4" rx="2" fill="#fff" />
      </g>
      <g transform="matrix(-.88 .45 0 1 75 25)">
        {[0, 10, 20].map((x, i) => (
          <circle
            key={x}
            cx={x}
            r="3"
            opacity={[1, 0.8, 0.6][i]}
            fill="white"
            className="st-indicator"
            style={{ animationDelay: i * 0.2 + 's' }}
          />
        ))}
      </g>
    </g>
  )
}

function Bead({ x, y, r }) {
  return (
    <g transform={`translate(${x} ${y})`}>
      <circle r={r} fill="url(#s-bead)" stroke="white" strokeWidth="1" />
    </g>
  )
}

export default function Stack({ className = 'st-stack' }) {
  return (
    <svg viewBox="0 0 310 260" fill="none" className={className} aria-hidden="true">
      <defs>
        <linearGradient id="s-side1">
          <stop stopColor="#dcd9ff" />
          <stop offset=".1" stopColor="#a5b2ff" />
          <stop offset=".43" stopColor="#9272f5" />
          <stop offset=".49" stopColor="#baa2ff" />
          <stop offset=".54" stopColor="#6033e1" />
          <stop offset=".83" stopColor="#793dfb" />
          <stop offset=".98" stopColor="#b4b1ff" />
          <stop offset="1" stopColor="#fff" />
        </linearGradient>
        <linearGradient id="s-side2">
          <stop stopColor="#fff" />
          <stop offset=".1" stopColor="#bdddff" />
          <stop offset=".45" stopColor="#c4abff" />
          <stop offset=".49" stopColor="#e0cbff" />
          <stop offset=".55" stopColor="#976fff" />
          <stop offset=".82" stopColor="#9979ff" />
          <stop offset=".98" stopColor="#dbd6ff" />
          <stop offset="1" stopColor="#fff" />
        </linearGradient>
        <linearGradient id="s-top1" x2="0" y2="1">
          <stop offset=".44" stopColor="#5032d8" />
          <stop offset=".74" stopColor="#957aff" />
          <stop offset=".86" stopColor="#cabfff" />
          <stop offset="1" stopColor="#fff" />
        </linearGradient>
        <linearGradient id="s-top2" x1="0" y1=".58" x2="1" y2=".42">
          <stop stopColor="#f8fbff" />
          <stop offset=".3" stopColor="#ccd6ff" />
          <stop offset=".6" stopColor="#fff6ff" />
          <stop offset="1" stopColor="#c5b9ff" />
        </linearGradient>
        <linearGradient id="s-brand" x2=".6" y2="1">
          <stop stopColor="#9366ff" />
          <stop offset="1" stopColor="#4b36d7" />
        </linearGradient>
        <radialGradient id="s-bead" cx=".3" cy=".23" r=".8">
          <stop stopColor="#fff" />
          <stop offset=".21" stopColor="#c3bcff" />
          <stop offset=".83" stopColor="#7753fb" />
          <stop offset="1" stopColor="#c2a9ff" />
        </radialGradient>
        <radialGradient id="s-shadow">
          <stop stopColor="#471dd4" stopOpacity=".7" />
          <stop offset=".68" stopColor="#6234dd" stopOpacity=".24" />
          <stop offset="1" stopColor="#8c61ed" stopOpacity="0" />
        </radialGradient>
      </defs>
      <ellipse cx="160" cy="207" rx="108" ry="49" fill="url(#s-shadow)" />
      <g className="st-plates">
        <path d="M15 182C-5 89 273 21 290 77" stroke="white" strokeWidth="1.5" />
        <Layer y="150" shade={1} />
        <Layer y="111" shade={1} />
        <g className="st-float">
          <Layer y="72" shade={2} />
          <g transform="matrix(1.46 .74 -1.46 .74 155 48)">
            <Ribbon fill="url(#s-brand)" />
          </g>
        </g>
        <path d="M15 182C33 244 317 150 290 77" stroke="white" strokeWidth="1.6" />
        <Bead x={67} y={204} r={12} />
        <Bead x={287} y={108} r={7} />
        <Bead x={53} y={60} r={7} />
        <path
          d="M258 31q1 14 13 15-12 1-13 15-1-14-13-15 12-1 13-15ZM33 105q1 9 9 10-8 1-9 10-1-9-9-10 8-1 9-10ZM248 184q1 12 10 13-9 1-10 13-1-12-10-13 9-1 10-13Z"
          fill="white"
        />
      </g>
    </svg>
  )
}
