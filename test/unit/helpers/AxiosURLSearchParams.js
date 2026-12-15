import assert from 'assert';
import AxiosURLSearchParams from '../../../lib/helpers/AxiosURLSearchParams.js';
import buildURL from '../../../lib/helpers/buildURL.js';

describe('helpers::AxiosURLSearchParams', function () {
  it('should keep null bytes percent-encoded', function () {
    const params = new AxiosURLSearchParams({ a: 'foo\x00bar' });
    const out = params.toString();
    assert.strictEqual(out, 'a=foo%00bar');
    assert.strictEqual(out.indexOf('\x00'), -1);
  });

  it('should keep null bytes percent-encoded in built URLs', function () {
    const url = buildURL('/api', { q: '\x00' });
    assert.strictEqual(url, '/api?q=%00');
  });

  it('should still encode spaces as + and special characters', function () {
    const params = new AxiosURLSearchParams({ a: "b c!'()~" });
    assert.strictEqual(params.toString(), 'a=b+c%21%27%28%29%7E');
  });
});
