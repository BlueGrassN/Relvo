import { useContext } from 'react';
import { ThemeContext } from '../../app/theme';
import { BrandMark } from '../../components/shared/Brand';
import Stack from '../../themes/studio/Stack';

// Decorative artwork only. Real node states are drawn separately in NodeSummary.
function Globe() {
  return (
    <svg className="ov-art ov-earth" viewBox="0 0 910 700" aria-hidden>
      {[
        'M95 392Q390 -70 721 310',
        'M171 230Q600 396 797 86',
        'M244 655Q349 285 720 110',
        'M400 134Q604 33 824 425',
      ].map((d, i) => (
        <g key={d} fill="none" stroke="currentColor">
          <path d={d} strokeWidth="2" opacity=".65" />
          <path
            d={d}
            pathLength="100"
            strokeWidth="5"
            strokeLinecap="round"
            className="ov-signal"
            style={{ animationDelay: -i * 0.8 + 's' }}
          />
        </g>
      ))}
    </svg>
  );
}

function Contours() {
  return (
    <svg className="ov-art ov-contours" viewBox="0 0 320 230" aria-hidden>
      <g transform="translate(160,115) rotate(-32)">
        {Array.from({ length: 38 }, (_, i) => (
          <path
            key={i}
            fill="none"
            stroke="currentColor"
            strokeWidth="1.15"
            vectorEffect="non-scaling-stroke"
            transform={`translate(${i * 2 - 47} ${i * 0.75 - 20}) scale(${0.14 + i / 30})`}
            d="M-134 -6 C-121 -60 -59 -123 10 -76 S125 -86 148 -22 S83 23 16 68 S-56 42 -96 36 Q-146 32 -134 -6Z"
          />
        ))}
      </g>
    </svg>
  );
}

function Relay() {
  return (
    <svg className="ov-art ov-relay" viewBox="0 0 320 224" aria-hidden>
      {[-1, 1].map((side) => (
        <g key={side} transform={`translate(160 112) scale(${side} 1)`}>
          {[-67, 0, 67].map((y, i) => {
            const d = `M0 0 C95 0 62 ${y} 146 ${y}`;
            return (
              <g key={y} stroke="currentColor" fill="none">
                <path d={d} opacity=".6" />
                <circle r="3.5" cx="146" cy={y} fill="currentColor" />
                <path
                  d={d}
                  pathLength="100"
                  strokeWidth="3"
                  className="ov-signal"
                  style={{ animationDelay: i * -0.8 + 's', animationDirection: side === 1 ? 'normal' : 'reverse' }}
                />
              </g>
            );
          })}
        </g>
      ))}
      <g className="ov-core">
        {[128, 112, 96].map((y) => (
          <g key={y} transform={`translate(160 ${y})`}>
            <path d="M-53 0v8q0 5 6 8l40 22q7 4 14 0l40-22q6-3 6-8V0" fill="#24311e" stroke="#a1d854" />
            <path
              d="M-47-7 -7-29Q0-33 7-29L47-7Q59 0 47 7L7 29Q0 33-7 29L-47 7Q-59 0-47-7Z"
              stroke="#c0ef81"
              fill="#30382b"
            />
          </g>
        ))}
        <g transform="matrix(.78 .42 -.78 .42 160 81)">
          <BrandMark inverse />
        </g>
      </g>
    </svg>
  );
}

export function DashboardArt() {
  const skin = useContext(ThemeContext)?.skin;
  switch (skin) {
    case 'coast':
      return null; // The entire card is a day or night landscape.
    case 'orbit':
      return <Globe />;
    case 'grid':
      return <Contours />;
    case 'flux':
      return <Relay />;
    default:
      return <Stack className="ov-art ov-stack" />;
  }
}
