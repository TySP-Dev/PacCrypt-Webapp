import { useState } from 'react';
import { TABS, useNav } from '../state/nav';
import { Icon } from './Sprite';

const LABEL: Record<(typeof TABS)[number], string> = {
  home: 'Home',
  vault: 'Vault',
  share: 'Share',
  tools: 'Tools',
  me: 'Me',
};

/** NavigationIndicator: bottom tab bar on phones, floating dock on desktop. */
export function Dock() {
  const { tab, go } = useNav();
  const [hover, setHover] = useState<number | null>(null);
  return (
    <nav className="dock glass" id="dock" data-rui="NavigationIndicator" aria-label="Sections">
      {TABS.map((t, i) => {
        // Settings is a page of Me.
        const on = t === tab || (t === 'me' && tab === 'settings');
        const scale = hover === null ? (on ? 1 : 0.4) : Math.max(1 - 0.2 * Math.abs(i - hover), 0.4);
        return (
          <button
            key={t}
            className={on ? 'on' : ''}
            data-tab={t}
            aria-current={t === tab ? 'page' : on ? 'true' : undefined}
            onClick={() => go(t)}
            onPointerEnter={(e) => e.pointerType === 'mouse' && setHover(i)}
            onPointerLeave={() => setHover(null)}
          >
            <span className="ni" style={{ transform: `scaleX(${scale})` }} />
            <span className="lbl">
              <Icon id={t} />
              {LABEL[t]}
            </span>
          </button>
        );
      })}
    </nav>
  );
}
