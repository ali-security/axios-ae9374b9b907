import assert from 'assert';
import axios from '../../../index.js';
import AxiosError from '../../../lib/core/AxiosError.js';
import mergeConfig from '../../../lib/core/mergeConfig.js';

function nestedParams(depth) {
  const params = {};
  let value = params;
  for (let i = 0; i < depth; i++) {
    value.next = {};
    value = value.next;
  }
  value.leaf = 'value';
  return params;
}

function isBadOptionValue(error) {
  return error instanceof AxiosError &&
    error.code === AxiosError.ERR_BAD_OPTION_VALUE &&
    !(error instanceof RangeError);
}

function dispatch(method, config) {
  return method === 'request' ? axios.request(config) :
    method === 'get' || method === 'delete' || method === 'head' || method === 'options' ?
      axios[method]('/resource', config) :
      axios[method]('/resource', {}, config);
}

describe('request input consistency', function () {
  ['request', 'get', 'post', 'postForm'].forEach(function (method) {
    it('rejects deep params through the ' + method + ' promise', function () {
      let request;
      const config = {
        params: nestedParams(3000),
        adapter: function () { throw new Error('adapter should not run'); }
      };
      assert.doesNotThrow(function () {
        request = dispatch(method, config);
      });
      assert.strictEqual(typeof request.then, 'function');
      return assert.rejects(request, function (error) {
        return error.code === 'ERR_BAD_OPTION_VALUE' && !(error instanceof RangeError);
      });
    });
  });

  it('retains supported nested params without mutating the caller', function () {
    const params = nestedParams(25);
    return axios.get('/resource', {
      params: params,
      adapter: function (config) {
        assert.notStrictEqual(config.params, params);
        assert.strictEqual(JSON.stringify(config.params), JSON.stringify(params));
        return Promise.resolve({data: 'ok', status: 200, headers: {}, config: config});
      }
    });
  });

  it('rejects circular params with a bounded error', function () {
    const params = {};
    params.next = params;
    return assert.rejects(axios.get('/resource', {params: params}), function (error) {
      return error.code === 'ERR_BAD_OPTION_VALUE';
    });
  });
});

describe('params recursion limits', function () {
  const methods = ['request', 'get', 'delete', 'head', 'options', 'post', 'put', 'patch',
    'postForm', 'putForm', 'patchForm'];

  methods.forEach(function (method) {
    it('rejects params nested 10000 levels deep through ' + method + ' without overflowing the stack', function () {
      let request;
      const config = {
        params: nestedParams(10000),
        adapter: function () { throw new Error('adapter should not run'); }
      };
      assert.doesNotThrow(function () {
        request = dispatch(method, config);
      });
      return assert.rejects(request, isBadOptionValue);
    });

    it('rejects self-referencing params through ' + method + ' without overflowing the stack', function () {
      let request;
      const params = {filter: {}};
      params.filter.self = params;
      const config = {
        params: params,
        adapter: function () { throw new Error('adapter should not run'); }
      };
      assert.doesNotThrow(function () {
        request = dispatch(method, config);
      });
      return assert.rejects(request, isBadOptionValue);
    });
  });

  it('rejects circular params nested inside arrays', function () {
    const list = [];
    list.push({items: list});
    return assert.rejects(axios.get('/resource', {
      params: {list: list},
      adapter: function () { throw new Error('adapter should not run'); }
    }), isBadOptionValue);
  });

  it('rejects deep params configured on an instance', function () {
    const instance = axios.create({
      adapter: function () { throw new Error('adapter should not run'); }
    });
    instance.defaults.params = nestedParams(10000);
    return assert.rejects(instance.get('/resource'), isBadOptionValue);
  });

  it('throws a bounded AxiosError instead of a RangeError from getUri and create', function () {
    assert.throws(function () {
      axios.getUri({url: '/resource', params: nestedParams(10000)});
    }, isBadOptionValue);
    assert.throws(function () {
      axios.create({params: nestedParams(10000)});
    }, isBadOptionValue);
  });

  it('throws a bounded AxiosError from mergeConfig for deep or circular params', function () {
    const circular = {};
    circular.next = circular;
    assert.throws(function () { mergeConfig({params: nestedParams(10000)}, {}); }, isBadOptionValue);
    assert.throws(function () { mergeConfig({}, {params: nestedParams(10000)}); }, isBadOptionValue);
    assert.throws(function () { mergeConfig({params: circular}, {}); }, isBadOptionValue);
    assert.throws(function () { mergeConfig({}, {params: circular}); }, isBadOptionValue);
  });

  it('accepts params nested up to the 100 level limit', function () {
    const params = nestedParams(100);
    const merged = mergeConfig({}, {params: params});
    assert.notStrictEqual(merged.params, params);
    assert.strictEqual(JSON.stringify(merged.params), JSON.stringify(params));
    assert.throws(function () { mergeConfig({}, {params: nestedParams(101)}); }, isBadOptionValue);
  });

  it('accepts shared, non-circular references in params', function () {
    const shared = {name: 'value'};
    return axios.get('/resource', {
      params: {first: shared, second: shared, list: [shared, shared]},
      adapter: function (config) {
        return Promise.resolve({data: config.params, status: 200, headers: {}, config: config});
      }
    }).then(function (response) {
      assert.deepStrictEqual(response.data, {
        first: {name: 'value'},
        second: {name: 'value'},
        list: [{name: 'value'}, {name: 'value'}]
      });
    });
  });

  it('keeps serializing ordinary nested params', function () {
    assert.strictEqual(
      axios.getUri({url: '/resource', params: {filter: {name: 'value'}, tags: ['a', 'b']}}),
      '/resource?filter[name]=value&tags[]=a&tags[]=b'
    );
  });
});
