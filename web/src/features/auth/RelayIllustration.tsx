import { Boxes, Database, Globe2, Server } from 'lucide-react';
import { BrandMark } from '../../components/shared/Brand';

// Circuit coordinates are in the same isometric plane as the station faces.
const stations = [
  { x: 163, y: 195, Icon: Globe2 },
  { x: 597, y: 195, Icon: Server },
  { x: 163, y: 445, Icon: Boxes },
  { x: 597, y: 445, Icon: Database },
];
const links = [
  'M-20 306 163 202 380 327 597 202 780 306',
  'M-20 348 163 452 380 327 597 452 780 348',
  'M-10 102 163 202 311 117 Q320 112 329 117 L431 176 Q440 181 449 176 L675 46',
  'M79 42 311 176 Q320 181 329 176 L431 117 Q440 112 449 117 L597 202 775 100',
  'M-10 552 163 452 311 537 Q320 542 329 537 L431 478 Q440 473 449 478 L675 608',
  'M79 612 311 478 Q320 473 329 478 L431 537 Q440 542 449 537 L597 452 775 555',
  'M-20 400 99 332 Q108 327 99 322 L48 293 Q39 288 48 283 L276 151',
  'M803 413 661 332 Q652 327 661 322 L712 293 Q721 288 712 283 L484 151',
];

const plate = 'M-117 -8 -14 -67 Q0 -75 14 -67 L117 -8 Q131 0 117 8 L14 67 Q0 75 -14 67 L-117 8 Q-131 0 -117 -8Z';

function StationBase() {
  return (
    <>
      <path
        fill="url(#rv-edges)"
        stroke="#819bff"
        strokeWidth="1.2"
        d="M-124 0v18q0 5 7 9l103 59q14 8 28 0l103-59q7-4 7-9V0Z"
      />
      <path fill="url(#rv-face)" stroke="#a5c5ff" strokeWidth="2" d={plate} />
      <path transform="scale(.9)" stroke="#acdaff" opacity=".35" fill="none" d={plate} />
      <path d="M-93 30l22 12m6 4 6 3M92 30l-33 19" stroke="#8ef8ff" strokeWidth="3" strokeLinecap="round" />
    </>
  );
}

function Hub() {
  return (
    <g transform="translate(380 272)">
      <g className="rv-relay-tint">
        <g transform="translate(0 64)" opacity=".8"><StationBase /></g>
        <g transform="translate(0 40)" opacity=".85"><StationBase /></g>
        <path d={plate} transform="translate(0 34)" fill="#57daff" filter="url(#rv-glow)" />
      </g>
      <g className="rv-hub">
        <g className="rv-relay-tint"><StationBase /></g>
        <path d={plate} transform="scale(.99)" fill="url(#rv-cap)" />
        <g transform="matrix(.866 .5 -.866 .5 0 -49.5) scale(2.75)">
          <BrandMark inverse />
        </g>
      </g>
    </g>
  );
}

/** Purely decorative. Packet travel uses CSS so reduced motion disables the whole scene. */
export function RelayIllustration() {
  return (
    <svg className="rv-relay" viewBox="0 0 760 640" aria-hidden="true" focusable="false">
      <defs>
        <pattern id="rv-grid" width="80" height="46" patternUnits="userSpaceOnUse" x="20" y="5">
          <path d="m0 0 80 46 M0 46 80 0" stroke="#a4cbff" strokeOpacity=".16" strokeWidth=".7" />
          <circle cx="40" cy="23" r="1.45" fill="#acc7ff" fillOpacity=".48" />
        </pattern>
        <linearGradient id="rv-face" x1="0" x2=".7" y1=".1" y2="1">
          <stop stopColor="#688ffc" />
          <stop offset=".43" stopColor="#2a51bd" />
          <stop offset="1" stopColor="#152e85" />
        </linearGradient>
        <linearGradient id="rv-edges">
          <stop stopColor="#1a3288" />
          <stop offset=".46" stopColor="#3f6ddd" />
          <stop offset=".5" stopColor="#7fa5ff" />
          <stop offset=".54" stopColor="#244bc1" />
          <stop offset="1" stopColor="#142157" />
        </linearGradient>
        <linearGradient id="rv-cap" x1=".08" x2=".9" y1=".26" y2=".9">
          <stop stopColor="#493d90" />
          <stop offset=".5" stopColor="#29235d" />
          <stop offset="1" stopColor="#161637" />
        </linearGradient>
        <filter id="rv-glow" x="-100%" y="-100%" width="300%" height="300%">
          <feGaussianBlur stdDeviation="7" />
        </filter>
      </defs>
      <g className="rv-relay-tint">
        <rect width="100%" height="100%" fill="url(#rv-grid)" />
        <g fill="none" strokeWidth="1.5" strokeLinecap="round">
          {links.map((d, index) => (
            <g key={d} className={index % 2 === 0 ? 'rv-route-a' : 'rv-route-b'}>
              <path d={d} stroke="currentColor" opacity={index > 1 ? '.34' : '.85'} />
              <path d={d} className="rv-packet" pathLength="1000" stroke="currentColor" strokeWidth="4" />
              <path d={d} className="rv-packet rv-packet-core" pathLength="1000" stroke="#fff" />
            </g>
          ))}
        </g>
        {[[320, 112], [440, 112], [320, 181], [440, 181], [320, 473], [440, 473], [320, 542], [440, 542],
          [105, 327], [655, 327], [46, 288], [714, 288]].map(([x, y]) => (
          <g key={`${x}-${y}`} transform={`translate(${x} ${y})`}>
            <ellipse rx="11" ry="6" fill="none" stroke="#7fd6ff" opacity=".45" />
            <ellipse rx="4" ry="2.5" fill="#d4edff" />
          </g>
        ))}
        {stations.map(({ x, y, Icon }) => (
          <g key={`${x}-${y}`} transform={`translate(${x} ${y})`}>
            <path d={plate} transform="translate(0 13) scale(.65)" stroke="#94ccff" fill="none" opacity=".45" />
            <path transform="translate(0 12) scale(.5)" d={plate} fill="#80d5ff" filter="url(#rv-glow)" />
            <g transform="translate(0 -7) scale(.49)"><StationBase /></g>
            <g transform="matrix(.866 .5 -.866 .5 0 -28)">
              <Icon size={42} strokeWidth={1.6} color="#e2f3ff" />
            </g>
          </g>
        ))}
      </g>
      <Hub />
    </svg>
  );
}
