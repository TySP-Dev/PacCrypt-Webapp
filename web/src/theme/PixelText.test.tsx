import { render } from '@testing-library/react';
import { PixelText, pixelRects } from './PixelText';

describe('PixelText', () => {
  it('draws the right number of pixels', () => {
    // "1" has 10 lit pixels in the 5×7 font.
    expect(pixelRects('1', 4, 1, 0).rects).toHaveLength(10);
    expect(pixelRects('11', 4, 1, 0).width).toBe((5 + 1 + 5) * 4);
  });
  it('labels for screen readers', () => {
    const { container } = render(<PixelText text="VAULT" />);
    expect(container.querySelector('.sr')?.textContent).toBe('VAULT');
    expect(container.querySelector('svg')?.getAttribute('aria-hidden')).toBe('true');
  });
});
