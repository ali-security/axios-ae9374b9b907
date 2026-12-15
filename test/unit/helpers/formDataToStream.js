import assert from 'assert';
import formDataToStream from '../../../lib/helpers/formDataToStream.js';

class SpecFormData {
  constructor() {
    this._entries = [];
    this[Symbol.toStringTag] = 'FormData';
  }
  append(name, value) {
    this._entries.push([name, value]);
  }
  entries() {
    return this._entries[Symbol.iterator]();
  }
  [Symbol.iterator]() {
    return this._entries[Symbol.iterator]();
  }
}

const makeBlobLike = ({ type, name, size, payload }) => ({
  type,
  name,
  size: size !== undefined && size !== null ? size : payload.byteLength,
  [Symbol.asyncIterator]: async function* () {
    yield payload;
  },
});

const collect = async (stream) => {
  const chunks = [];
  for await (const chunk of stream) {
    chunks.push(Buffer.from(chunk));
  }
  return Buffer.concat(chunks).toString('utf8');
};

const assertContains = (body, str) => {
  assert.ok(body.indexOf(str) !== -1, `expected body to contain ${JSON.stringify(str)}, got ${JSON.stringify(body)}`);
};

const assertNotContains = (body, str) => {
  assert.strictEqual(body.indexOf(str), -1, `expected body not to contain ${JSON.stringify(str)}, got ${JSON.stringify(body)}`);
};

describe('helpers::formDataToStream (GHSA-445q-vr5w-6q77 CRLF injection)', function () {
  it('should strip CRLF sequences from blob.type to prevent multipart header injection', async function () {
    const fd = new SpecFormData();
    fd.append('photo', makeBlobLike({
      type: 'image/jpeg\r\nX-Injected-Header: PWNED\r\nX-Evil: bad',
      name: 'photo.jpg',
      payload: Buffer.from('PAYLOAD'),
    }));

    const body = await collect(formDataToStream(fd, () => {}));

    assertNotContains(body, '\r\nX-Injected-Header');
    assertNotContains(body, '\r\nX-Evil');
    assertContains(body, 'Content-Type: image/jpegX-Injected-Header: PWNEDX-Evil: bad\r\n');
  });

  it('should strip bare \\r and bare \\n from blob.type', async function () {
    const fd = new SpecFormData();
    fd.append('f', makeBlobLike({
      type: 'text/plain\rX-A: 1\nX-B: 2',
      name: 'f.txt',
      payload: Buffer.from('x'),
    }));

    const body = await collect(formDataToStream(fd, () => {}));

    assert.ok(!/^X-A:/m.test(body), `unexpected X-A header line in ${JSON.stringify(body)}`);
    assert.ok(!/^X-B:/m.test(body), `unexpected X-B header line in ${JSON.stringify(body)}`);
  });

  it('should preserve legitimate Content-Type values', async function () {
    const fd = new SpecFormData();
    fd.append('doc', makeBlobLike({
      type: 'application/json; charset=utf-8',
      name: 'doc.json',
      payload: Buffer.from('{}'),
    }));

    const body = await collect(formDataToStream(fd, () => {}));

    assertContains(body, 'Content-Type: application/json; charset=utf-8\r\n');
  });

  it('should default missing blob.type to application/octet-stream', async function () {
    const fd = new SpecFormData();
    fd.append('bin', makeBlobLike({
      type: '',
      name: 'bin',
      payload: Buffer.from([0x00, 0x01]),
    }));

    const body = await collect(formDataToStream(fd, () => {}));

    assertContains(body, 'Content-Type: application/octet-stream\r\n');
  });

  it('should escape CRLF and quotes in blob.name (Content-Disposition)', async function () {
    const fd = new SpecFormData();
    fd.append('up', makeBlobLike({
      type: 'text/plain',
      name: 'evil\r\nX-Bad: 1".jpg',
      payload: Buffer.from('x'),
    }));

    const body = await collect(formDataToStream(fd, () => {}));

    assertNotContains(body, '\r\nX-Bad: 1');
    assertContains(body, 'filename="evil%0D%0AX-Bad: 1%22.jpg"');
  });

  it('should report stable contentLength that matches emitted bytes', async function () {
    const fd = new SpecFormData();
    fd.append('photo', makeBlobLike({
      type: 'image/jpeg\r\nX-Injected: PWNED',
      name: 'photo.jpg',
      payload: Buffer.from('PAYLOAD'),
    }));

    let reportedLength;
    const stream = formDataToStream(fd, (h) => {
      reportedLength = h['Content-Length'];
    }, { boundary: 'test-boundary-abc' });

    const body = await collect(stream);

    assert.strictEqual(Buffer.byteLength(body, 'utf8'), reportedLength);
  });
});
