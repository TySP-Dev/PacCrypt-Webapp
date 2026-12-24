/** Our own icons (from mock 7) and the ShinyText gradient, defined once and used with <use href>. */
import { useReducedMotion } from '../theme/motion';

export function Sprite() {
  const reduce = useReducedMotion();
  return (
    <svg width="0" height="0" style={{ position: 'absolute' }} aria-hidden="true">
      <defs>
        <linearGradient id="shine" gradientUnits="userSpaceOnUse" x1="0" y1="0" x2="192" y2="0">
          <stop offset="0" stopColor="#ffd400" />
          <stop offset=".42" stopColor="#ffd400" />
          <stop offset=".5" stopColor="#ffffff" />
          <stop offset=".58" stopColor="#ffd400" />
          <stop offset="1" stopColor="#ffd400" />
          {!reduce && (
            <animateTransform
              attributeName="gradientTransform"
              type="translate"
              values="-230 0;260 0;260 0"
              keyTimes="0;.55;1"
              dur="3.4s"
              repeatCount="indefinite"
            />
          )}
        </linearGradient>
      </defs>
      <symbol id="i-home" viewBox="0 0 24 24">
        <path d="M3 11.5 12 4l9 7.5" />
        <path d="M5.5 9.8V20h13V9.8" />
        <path d="M10 20v-5h4v5" />
      </symbol>
      <symbol id="i-vault" viewBox="0 0 24 24">
        <rect x="3" y="4" width="18" height="16" rx="3" />
        <circle cx="12" cy="12" r="3.2" />
        <path d="M12 8.8V7M12 17v-1.8M15.2 12H17M7 12h1.8" />
      </symbol>
      <symbol id="i-share" viewBox="0 0 24 24">
        <path d="M21 12a8 8 0 0 1-11.6 7.1L4 20l1-4.6A8 8 0 1 1 21 12Z" />
        <rect x="9" y="11" width="6" height="4.5" rx="1" />
        <path d="M10.2 11V9.6a1.8 1.8 0 0 1 3.6 0V11" />
      </symbol>
      <symbol id="i-tools" viewBox="0 0 24 24">
        <rect x="3.5" y="3.5" width="7" height="7" rx="1.5" />
        <rect x="13.5" y="3.5" width="7" height="7" rx="1.5" />
        <rect x="3.5" y="13.5" width="7" height="7" rx="1.5" />
        <circle cx="17" cy="17" r="3.6" />
      </symbol>
      <symbol id="i-me" viewBox="0 0 24 24">
        <circle cx="12" cy="8.5" r="4" />
        <path d="M4.5 20c1.2-3.6 4-5.5 7.5-5.5s6.3 1.9 7.5 5.5" />
      </symbol>
      <symbol id="i-lock" viewBox="0 0 24 24">
        <rect x="4.5" y="10.5" width="15" height="10" rx="2" />
        <path d="M8 10.5V8a4 4 0 0 1 8 0v2.5" />
      </symbol>
      <symbol id="i-bug" viewBox="0 0 24 24">
        <rect x="7" y="8" width="10" height="12" rx="5" />
        <path d="M9 8a3 3 0 0 1 6 0M3.5 13H7M17 13h3.5M4.5 8.5 7.5 10M19.5 8.5 16.5 10M4.5 18.5l3-1.5M19.5 18.5l-3-1.5M12 11v9" />
      </symbol>
      <symbol id="i-eye" viewBox="0 0 24 24">
        <path d="M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12Z" />
        <circle cx="12" cy="12" r="3" />
      </symbol>
      <symbol id="i-sync" viewBox="0 0 24 24">
        <path d="M20 12a8 8 0 0 1-14.5 4.6M4 12a8 8 0 0 1 14.5-4.6" />
        <path d="M18.5 3.5v4h-4M5.5 20.5v-4h4" />
      </symbol>
      <symbol id="i-search" viewBox="0 0 24 24">
        <circle cx="11" cy="11" r="6.5" />
        <path d="m20 20-4.2-4.2" />
      </symbol>
      <symbol id="i-shield" viewBox="0 0 24 24">
        <path d="M12 3 4.5 6v5.5c0 4.6 3.2 8.2 7.5 9.5 4.3-1.3 7.5-4.9 7.5-9.5V6Z" />
        <path d="m8.8 12.2 2.3 2.3 4.3-4.6" />
      </symbol>
      <symbol id="i-cmd" viewBox="0 0 24 24">
        <path d="M9 6.5A2.5 2.5 0 1 0 6.5 9H9V6.5ZM15 6.5A2.5 2.5 0 1 1 17.5 9H15V6.5ZM9 17.5A2.5 2.5 0 1 1 6.5 15H9v2.5ZM15 17.5a2.5 2.5 0 1 0 2.5-2.5H15v2.5Z" />
        <rect x="9" y="9" width="6" height="6" />
      </symbol>
      <symbol id="i-pac" viewBox="0 0 46 46">
        <path d="M23 23 L44 10 A22 22 0 1 0 44 36 Z" fill="#ffd400" stroke="none" />
        <circle cx="25" cy="12" r="3" fill="#05060f" stroke="none" />
      </symbol>
    </svg>
  );
}

export function Icon({
  id,
  small,
  style,
  className,
}: {
  id: string;
  small?: boolean;
  style?: React.CSSProperties;
  className?: string;
}) {
  return (
    <svg
      className={`i${small ? ' s' : ''}${className ? ` ${className}` : ''}`}
      style={style}
      aria-hidden="true"
    >
      <use href={`#i-${id}`} />
    </svg>
  );
}
