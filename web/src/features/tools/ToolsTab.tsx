import { EncryptTool } from '../encrypt/EncryptTool';
import { PasswordTool } from '../passwords/PasswordTool';
import { PixelText } from '../../theme/PixelText';
import { useNav } from '../../state/nav';
import { recordEncrypt } from '../../app/rewards';

export default function ToolsTab() {
  const go = useNav((s) => s.go);
  return (
    <section className="sec on" id="s-tools" aria-labelledby="tools-h">
      <div className="sechead">
        <h2 id="tools-h">
          <PixelText text="TOOLS" px={5} />
        </h2>
        <p>Everything runs in WebAssembly on this device.</p>
      </div>
      <div className="toolpick">
        <button
          className="tile"
          style={{ '--c': 'var(--cyan)' } as React.CSSProperties}
          onClick={() => go('tools', 't-text')}
        >
          <span className="ti">🔐</span>Text
        </button>
        <button
          className="tile"
          style={{ '--c': 'var(--green)' } as React.CSSProperties}
          onClick={() => go('tools', 't-files')}
        >
          <span className="ti">🗂️</span>Files
        </button>
        <button
          className="tile"
          style={{ '--c': 'var(--magenta)' } as React.CSSProperties}
          onClick={() => go('tools', 't-pass')}
        >
          <span className="ti">✨</span>Passwords
        </button>
        <button
          className="tile"
          style={{ '--c': 'var(--yellow)' } as React.CSSProperties}
          onClick={() => go('tools', 't-arcade')}
        >
          <span className="ti">👾</span>Arcade
        </button>
      </div>
      <EncryptTool onEncrypted={recordEncrypt} />
      <div className="glass card" id="t-files">
        <div className="hdr">
          <h3 style={{ color: 'var(--green)' }}>Files</h3>
        </div>
        <p className="small dim">File encryption arrives with the next update.</p>
      </div>
      <PasswordTool />
      <div className="glass card y" id="t-arcade">
        <div className="hdr">
          <h3 style={{ color: 'var(--yellow)' }}>Arcade</h3>
        </div>
        <p className="small dim">Pac-Man is on its way.</p>
      </div>
    </section>
  );
}
