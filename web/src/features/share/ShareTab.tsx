import { useState, type ReactNode } from 'react';
import { PixelText } from '../../theme/PixelText';
import { useNav } from '../../state/nav';
import { MyShares, PacShareSend } from './PacShareSend';
import { Pickup } from './Pickup';
import { takeShareFragment } from './fragment';
import { ChatShare, OpenPackage } from './chat/ChatShare';
import { Pix } from '../../components/Pix';

export default function ShareTab() {
  const pane = useNav((s) => s.pane);
  const go = useNav((s) => s.go);
  // A link opened while signed in lands here, on the "Open" pane.
  const [fragment] = useState(() => takeShareFragment());
  const mode = fragment || pane === 'open' ? 'open' : 'send';
  const header = (settings?: ReactNode) => (
    <div className="hdr">
      <div>
        <h3 style={{ color: 'var(--yellow)' }}>Share with anyone · PacShare</h3>
        <div className="tiny dim" style={{ marginTop: 4 }}>
          Opens in any browser, no account needed
        </div>
      </div>
      <div className="row hdracts">
        {settings}
        <div className="seg" role="tablist">
          <button
            role="tab"
            aria-selected={mode === 'send'}
            className={mode === 'send' ? 'on' : ''}
            onClick={() => go('share', null, 'send')}
          >
            Send
          </button>
          <button
            role="tab"
            aria-selected={mode === 'open'}
            className={mode === 'open' ? 'on' : ''}
            onClick={() => go('share', null, 'open')}
            id="psOpenTab"
          >
            Open
          </button>
        </div>
      </div>
    </div>
  );
  return (
    <section className="sec on" id="s-share">
      <div className="sechead">
        <h2>
          <PixelText text="SHARE" px={5} />
        </h2>
        <p>Send encrypted text and files to friends in Patchwork chat, or to anyone with a link.</p>
      </div>
      <ChatShare />
      <div className="glass card y" id="pacshare">
        {mode === 'send' ? (
          <>
            <PacShareSend header={header} />
            <div className="explain">
              <span>
                <Pix id="globe" size={24} />
              </span>
              <div>
                Recipients open PacCrypt directly in their browser. <b>No account needed.</b> To send to
                another Patchwork player, Secure Chat Share needs no passwords at all.
              </div>
            </div>
            <MyShares />
          </>
        ) : (
          <>
            {header()}
            <Pickup initial={fragment} />
            <OpenPackage />
          </>
        )}
      </div>
    </section>
  );
}
