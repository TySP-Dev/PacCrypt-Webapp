import { ArcadeCard } from '../arcade/ArcadeCard';
import { EncryptTool } from '../encrypt/EncryptTool';
import { PasswordTool } from '../passwords/PasswordTool';
import { FileTool } from '../files/FileTool';
import { QuickCode } from './QuickCode';
import { PixelText } from '../../theme/PixelText';
import { useNav } from '../../state/nav';
import { recordEncrypt } from '../../app/rewards';
import { useProfile } from '../../account/profile';
import { EncryptKeyActions } from '../vault/EncryptKeyActions';
import { setPendingPassword } from '../vault/pending';
import { Pix } from '../../components/Pix';

export default function ToolsTab() {
  const go = useNav((s) => s.go);
  const unlocked = useProfile((s) => s.phase === 'unlocked');
  return (
    <section className="sec on" id="s-tools" aria-labelledby="tools-h">
      <div className="sechead">
        <h2 id="tools-h">
          <PixelText text="TOOLS" px={5} />
        </h2>
        <p>Everything runs on this device. Nothing is uploaded.</p>
      </div>
      <div className="toolpick">
        <button
          className="tile"
          style={{ '--c': 'var(--magenta)' } as React.CSSProperties}
          onClick={() => go('tools', 't-pass')}
        >
          <span className="ti">
            <Pix id="spark" size={24} />
          </span>
          Passwords
        </button>
        <button
          className="tile"
          style={{ '--c': 'var(--cyan)' } as React.CSSProperties}
          onClick={() => go('tools', 't-code')}
        >
          <span className="ti">
            <Pix id="digits" size={24} />
          </span>
          2FA code
        </button>
        <button
          className="tile"
          style={{ '--c': 'var(--cyan)' } as React.CSSProperties}
          onClick={() => go('tools', 't-text')}
        >
          <span className="ti">
            <Pix id="lock" size={24} />
          </span>
          Text
        </button>
        <button
          className="tile"
          style={{ '--c': 'var(--green)' } as React.CSSProperties}
          onClick={() => go('tools', 't-files')}
        >
          <span className="ti">
            <Pix id="files" size={24} />
          </span>
          Files
        </button>
        <button
          className="tile"
          style={{ '--c': 'var(--yellow)' } as React.CSSProperties}
          onClick={() => go('tools', 't-arcade')}
        >
          <span className="ti">
            <Pix id="stick" size={24} />
          </span>
          Arcade
        </button>
      </div>
      <PasswordTool
        onSave={
          unlocked
            ? (pw) => {
                setPendingPassword(pw);
                go('vault', null, 'logins');
              }
            : undefined
        }
      />
      <QuickCode />
      <EncryptTool
        onEncrypted={recordEncrypt}
        extraKeyActions={(current, use) =>
          unlocked ? <EncryptKeyActions current={current} use={use} /> : null
        }
      />
      <FileTool />
      <ArcadeCard />
    </section>
  );
}
