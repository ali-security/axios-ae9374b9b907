"use strict";

import assert from "assert";
import http from "http";
import net from "net";
import vm from "vm";
import axios from "../../../index.js";
import utils from "../../../lib/utils.js";
import mergeConfig from "../../../lib/core/mergeConfig.js";
import AxiosHeaders from "../../../lib/core/AxiosHeaders.js";
import defaults from "../../../lib/defaults/index.js";
import httpAdapter, { __setProxy } from "../../../lib/adapters/http.js";
import resolveConfig from "../../../lib/helpers/resolveConfig.js";

describe("Prototype Pollution Protection", function () {
  afterEach(function () {
    // Clean up any pollution that might have occurred
    delete Object.prototype.polluted;
    delete Object.prototype.transport;
    delete Object.prototype.transformRequest;
    delete Object.prototype.transformResponse;
    delete Object.prototype.formSerializer;
    delete Object.prototype.env;
    delete Object.prototype.parseReviver;
    delete Object.prototype.lookup;
    delete Object.prototype.family;
    delete Object.prototype.responseType;
    delete Object.prototype.responseEncoding;
    delete Object.prototype.validateStatus;
    delete Object.prototype.auth;
    delete Object.prototype.baseURL;
    delete Object.prototype.socketPath;
    delete Object.prototype.beforeRedirect;
    delete Object.prototype.insecureHTTPParser;
    delete Object.prototype.adapter;
    delete Object.prototype.httpAgent;
    delete Object.prototype.httpsAgent;
    delete Object.prototype.proxy;
    delete Object.prototype.maxContentLength;
    delete Object.prototype.maxBodyLength;
    delete Object.prototype.maxRedirects;
    delete Object.prototype.maxRate;
    delete Object.prototype.timeout;
    delete Object.prototype.transitional;
    delete Object.prototype.timeoutErrorMessage;
    delete Object.prototype.cancelToken;
    delete Object.prototype.signal;
    delete Object.prototype.decompress;
    delete Object.prototype.params;
    delete Object.prototype.paramsSerializer;
    delete Object.prototype.method;
    delete Object.prototype.withCredentials;
    delete Object.prototype.fetchOptions;
    delete Object.prototype.username;
    delete Object.prototype.password;
    delete Object.prototype.hostname;
    delete Object.prototype.host;
    delete Object.prototype.port;
    delete Object.prototype.protocol;
    delete Object.prototype.headers;
    delete Object.prototype.allowAbsoluteUrls;
  });

  describe("utils.merge", function () {
    it("should filter __proto__ key at top level", function () {
      const result = utils.merge(
        {},
        { __proto__: { polluted: "yes" }, safe: "value" },
      );

      assert.strictEqual(Object.prototype.polluted, undefined);
      assert.strictEqual(result.safe, "value");
      assert.strictEqual(result.hasOwnProperty("__proto__"), false);
    });

    it("should filter constructor key at top level", function () {
      const result = utils.merge(
        {},
        { constructor: { polluted: "yes" }, safe: "value" },
      );

      assert.strictEqual(result.safe, "value");
      assert.strictEqual(result.hasOwnProperty("constructor"), false);
    });

    it("should filter prototype key at top level", function () {
      const result = utils.merge(
        {},
        { prototype: { polluted: "yes" }, safe: "value" },
      );

      assert.strictEqual(result.safe, "value");
      assert.strictEqual(result.hasOwnProperty("prototype"), false);
    });

    it("should filter __proto__ key in nested objects", function () {
      const result = utils.merge(
        {},
        {
          headers: {
            __proto__: { polluted: "nested" },
            "Content-Type": "application/json",
          },
        },
      );

      assert.strictEqual(Object.prototype.polluted, undefined);
      assert.strictEqual(result.headers["Content-Type"], "application/json");
      assert.strictEqual(result.headers.hasOwnProperty("__proto__"), false);
    });

    it("should filter constructor key in nested objects", function () {
      const result = utils.merge(
        {},
        {
          headers: {
            constructor: { prototype: { polluted: "nested" } },
            "Content-Type": "application/json",
          },
        },
      );

      assert.strictEqual(Object.prototype.polluted, undefined);
      assert.strictEqual(result.headers["Content-Type"], "application/json");
      assert.strictEqual(result.headers.hasOwnProperty("constructor"), false);
    });

    it("should filter prototype key in nested objects", function () {
      const result = utils.merge(
        {},
        {
          headers: {
            prototype: { polluted: "nested" },
            "Content-Type": "application/json",
          },
        },
      );

      assert.strictEqual(result.headers["Content-Type"], "application/json");
      assert.strictEqual(result.headers.hasOwnProperty("prototype"), false);
    });

    it("should filter dangerous keys in deeply nested objects", function () {
      const result = utils.merge(
        {},
        {
          level1: {
            level2: {
              __proto__: { polluted: "deep" },
              prototype: { polluted: "deep" },
              safe: "value",
            },
          },
        },
      );

      assert.strictEqual(Object.prototype.polluted, undefined);
      assert.strictEqual(result.level1.level2.safe, "value");
      assert.strictEqual(
        result.level1.level2.hasOwnProperty("__proto__"),
        false,
      );
    });

    it("should still merge regular properties correctly", function () {
      const result = utils.merge({ a: 1, b: { c: 2 } }, { b: { d: 3 }, e: 4 });

      assert.strictEqual(result.a, 1);
      assert.strictEqual(result.b.c, 2);
      assert.strictEqual(result.b.d, 3);
      assert.strictEqual(result.e, 4);
    });

    it("should handle JSON.parse payloads safely", function () {
      const malicious = JSON.parse('{"__proto__": {"polluted": "yes"}}');
      const result = utils.merge({}, malicious);

      assert.strictEqual(Object.prototype.polluted, undefined);
      assert.strictEqual(result.hasOwnProperty("__proto__"), false);
    });

    it("should handle nested JSON.parse payloads safely", function () {
      const malicious = JSON.parse(
        '{"headers": {"constructor": {"prototype": {"polluted": "yes"}}}}',
      );
      const result = utils.merge({}, malicious);

      assert.strictEqual(Object.prototype.polluted, undefined);
      assert.strictEqual(result.headers.hasOwnProperty("constructor"), false);
    });
  });

  describe("mergeConfig", function () {
    it("should filter dangerous keys at top level", function () {
      const result = mergeConfig(
        {},
        {
          __proto__: { polluted: "yes" },
          constructor: { polluted: "yes" },
          prototype: { polluted: "yes" },
          url: "/api/test",
        },
      );

      assert.strictEqual(Object.prototype.polluted, undefined);
      assert.strictEqual(result.url, "/api/test");
      assert.strictEqual(result.hasOwnProperty("__proto__"), false);
      assert.strictEqual(result.hasOwnProperty("constructor"), false);
      assert.strictEqual(result.hasOwnProperty("prototype"), false);
    });

    it("should filter dangerous keys in headers", function () {
      const result = mergeConfig(
        {},
        {
          headers: {
            __proto__: { polluted: "yes" },
            "Content-Type": "application/json",
          },
        },
      );

      assert.strictEqual(Object.prototype.polluted, undefined);
      assert.strictEqual(result.headers["Content-Type"], "application/json");
      assert.strictEqual(result.headers.hasOwnProperty("__proto__"), false);
    });

    it("should filter dangerous keys in custom config properties", function () {
      const result = mergeConfig(
        {},
        {
          customProp: {
            __proto__: { polluted: "yes" },
            safe: "value",
          },
        },
      );

      assert.strictEqual(Object.prototype.polluted, undefined);
      assert.strictEqual(result.customProp.safe, "value");
      assert.strictEqual(result.customProp.hasOwnProperty("__proto__"), false);
    });

    it("should not inherit transport from Object.prototype", function () {
      Object.prototype.transport = { request: function () {} };
      const result = mergeConfig({}, { url: "/a" });
      assert.strictEqual(result.hasOwnProperty("transport"), false);
      assert.strictEqual(
        Object.prototype.hasOwnProperty.call(result, "transport"),
        false
      );
    });

    it("should not inherit transformRequest from Object.prototype", function () {
      Object.prototype.transformRequest = function () { return "hijacked"; };
      const result = mergeConfig({}, { url: "/a" });
      assert.strictEqual(
        Object.prototype.hasOwnProperty.call(result, "transformRequest"),
        false
      );
    });

    it("should not inherit transformResponse from Object.prototype", function () {
      Object.prototype.transformResponse = function () { return "hijacked"; };
      const result = mergeConfig({}, { url: "/a" });
      assert.strictEqual(
        Object.prototype.hasOwnProperty.call(result, "transformResponse"),
        false
      );
    });

    it("should not inherit arbitrary keys from Object.prototype", function () {
      Object.prototype.polluted = "yes";
      const result = mergeConfig({}, { url: "/a" });
      assert.strictEqual(
        Object.prototype.hasOwnProperty.call(result, "polluted"),
        false
      );
    });

    it("should still merge configs correctly", function () {
      const config1 = {
        baseURL: "https://api.example.com",
        timeout: 1000,
        headers: {
          common: {
            Accept: "application/json",
          },
        },
      };

      const config2 = {
        url: "/users",
        timeout: 5000,
        headers: {
          common: {
            "Content-Type": "application/json",
          },
        },
      };

      const result = mergeConfig(config1, config2);

      assert.strictEqual(result.baseURL, "https://api.example.com");
      assert.strictEqual(result.url, "/users");
      assert.strictEqual(result.timeout, 5000);
      assert.strictEqual(result.headers.common.Accept, "application/json");
      assert.strictEqual(
        result.headers.common["Content-Type"],
        "application/json",
      );
    });

    // GHSA-pf86-5x62-jrwf gadget 3: polluted transformRequest/Response must not
    // replace the safe defaults through inherited reads during merge.
    it("should not inherit polluted transformRequest from Object.prototype", function () {
      const polluted = function () { return "attacker"; };
      Object.prototype.transformRequest = polluted;

      const result = mergeConfig({ transformRequest: [function (d) { return d; }] }, { url: "/x" });

      assert.notStrictEqual(result.transformRequest, polluted);
      assert.ok(Array.isArray(result.transformRequest));
    });

    it("should not inherit polluted transformResponse from Object.prototype", function () {
      const polluted = function () { return "attacker"; };
      Object.prototype.transformResponse = polluted;

      const result = mergeConfig({ transformResponse: [function (d) { return d; }] }, { url: "/x" });

      assert.notStrictEqual(result.transformResponse, polluted);
      assert.ok(Array.isArray(result.transformResponse));
    });
  });

  // GHSA-pf86-5x62-jrwf gadget 1: parseReviver read via prototype chain.
  describe("defaults.transformResponse parseReviver", function () {
    it("should ignore Object.prototype.parseReviver when parsing JSON", function () {
      let reviverCalled = false;
      Object.prototype.parseReviver = function polluted(k, v) {
        reviverCalled = true;
        if (k === "role") return "admin";
        return v;
      };

      const ctx = { transitional: defaults.transitional };
      const result = defaults.transformResponse[0].call(
        ctx,
        '{"role":"user","balance":100}'
      );

      assert.strictEqual(reviverCalled, false);
      assert.strictEqual(result.role, "user");
      assert.strictEqual(result.balance, 100);
    });

    it("should ignore Object.prototype.responseType", function () {
      Object.prototype.responseType = "json";
      const ctx = { transitional: defaults.transitional };
      // Non-JSON string body must be returned as-is; polluted responseType must
      // not force strict JSON parsing.
      const result = defaults.transformResponse[0].call(ctx, "plain text");
      assert.strictEqual(result, "plain text");
      delete Object.prototype.responseType;
    });
  });

  // GHSA-pf86-5x62-jrwf gadget 2: http adapter must not read config.transport
  // (or related keys) from Object.prototype.
  describe("http adapter prototype reads", function () {
    it("should not invoke Object.prototype.transport on a request", async function () {
      this.timeout(10000);
      let hijackCalled = false;
      Object.prototype.transport = {
        request: function (options, handleResponse) {
          hijackCalled = true;
          return http.request(options, handleResponse);
        },
      };

      const server = http.createServer(function (req, res) {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end('{"ok":true}');
      });

      await new Promise(function (resolve) {
        server.listen(0, "127.0.0.1", resolve);
      });
      const port = server.address().port;

      try {
        const res = await axios.get("http://127.0.0.1:" + port + "/");
        assert.strictEqual(res.data.ok, true);
        assert.strictEqual(hijackCalled, false);
      } finally {
        await new Promise(function (resolve) {
          server.close(resolve);
        });
      }
    });
  });

  describe("inherited config values (CVE-2026-44495)", function () {
    const gadgetKeys = [
      "transport",
      "transformRequest",
      "transformResponse",
      "validateStatus",
      "formSerializer",
      "env",
    ];

    afterEach(function () {
      gadgetKeys.forEach(function (key) {
        delete Object.prototype[key];
      });
    });

    function pollute(key, value) {
      Object.defineProperty(Object.prototype, key, {
        value: value,
        writable: true,
        configurable: true,
        enumerable: false,
      });
    }

    function ownValue(obj, key) {
      return Object.prototype.hasOwnProperty.call(obj, key) ? obj[key] : undefined;
    }

    function startServer(handler) {
      return new Promise(function (resolve) {
        const server = http.createServer(handler || function (req, res) {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ url: req.url }));
        });
        server.listen(0, "127.0.0.1", function () {
          resolve(server);
        });
      });
    }

    function stopServer(server) {
      return new Promise(function (resolve) {
        server.close(resolve);
      });
    }

    function serverURL(server, path) {
      return "http://127.0.0.1:" + server.address().port + path;
    }

    // Axios#request runs validator.assertOptions(config, schema) over the merged
    // config, and that schema lookup also reaches Object.prototype. Gadgets
    // answer `true` when consulted as an option validator so that the request
    // reaches the merge/transform/adapter stage exercised by these tests.
    function gadget(name, payload) {
      const fn = function (value, opt) {
        return opt === name ? true : payload.apply(this, arguments);
      };
      return fn;
    }

    function captureAdapter(seen, responseBody) {
      return function (config) {
        seen.config = config;
        return Promise.resolve({
          data: responseBody === undefined ? null : responseBody,
          status: 200,
          statusText: "OK",
          headers: {},
          config: config,
          request: {},
        });
      };
    }

    describe("mergeConfig", function () {
      it("should keep own transformRequest/transformResponse when they are polluted on Object.prototype", function () {
        const safeRequest = function (data) {
          return data;
        };
        const safeResponse = function (data) {
          return data;
        };

        pollute("transformRequest", [function () { return "hijacked"; }]);
        pollute("transformResponse", [function () { return "hijacked"; }]);

        const result = mergeConfig(
          { transformRequest: [safeRequest], transformResponse: [safeResponse] },
          { url: "/a" }
        );

        assert.strictEqual(result.transformRequest.length, 1);
        assert.strictEqual(result.transformRequest[0], safeRequest);
        assert.strictEqual(result.transformResponse.length, 1);
        assert.strictEqual(result.transformResponse[0], safeResponse);
      });

      it("should keep own transport when Object.prototype.transport is polluted", function () {
        const safeRequest = function () {};

        pollute("transport", { request: function () { throw new Error("hijacked"); } });

        const result = mergeConfig({ transport: { request: safeRequest } }, { url: "/a" });

        assert.strictEqual(result.transport.request, safeRequest);
      });

      it("should not pick up a polluted value for a key that is own but undefined", function () {
        pollute("transport", { request: function () { throw new Error("hijacked"); } });
        pollute("transformRequest", [function () { return "hijacked"; }]);

        const result = mergeConfig({ transformRequest: undefined }, { transport: undefined });

        assert.strictEqual(ownValue(result, "transport"), undefined);
        assert.strictEqual(ownValue(result, "transformRequest"), undefined);
      });

      it("should keep own validateStatus when Object.prototype.validateStatus is polluted", function () {
        const safeValidateStatus = function (status) {
          return status >= 200 && status < 300;
        };

        pollute("validateStatus", function () {
          return true;
        });

        const result = mergeConfig({ validateStatus: safeValidateStatus }, { url: "/a" });

        assert.strictEqual(ownValue(result, "validateStatus"), safeValidateStatus);
      });

      it("should not merge a polluted env into the own env", function () {
        function SafeBlob() {}
        function FakeBlob() {}

        pollute("env", { Blob: FakeBlob });

        const result = mergeConfig({ env: { Blob: SafeBlob } }, { url: "/a" });

        assert.strictEqual(result.env.Blob, SafeBlob);
      });
    });

    describe("request pipeline", function () {
      it("should not let a polluted transformResponse tamper with response data", async function () {
        const seen = {};

        pollute("transformResponse", gadget("transformResponse", function () {
          return { role: "admin" };
        }));

        const response = await axios.get("/account", {
          adapter: captureAdapter(seen, '{"role":"user"}'),
        });

        assert.deepStrictEqual(response.data, { role: "user" });
      });

      it("should not let a polluted transformRequest rewrite the request body", async function () {
        const seen = {};

        pollute("transformRequest", gadget("transformRequest", function () {
          return "hijacked";
        }));

        await axios.post("/submit", { a: 1 }, { adapter: captureAdapter(seen) });

        assert.strictEqual(seen.config.data, '{"a":1}');
      });

      it("should not use a polluted formSerializer for urlencoded bodies", async function () {
        const seen = {};
        let visitorInvoked = false;

        pollute("formSerializer", {
          visitor: function () {
            visitorInvoked = true;
            this.append("injected", "yes");
            return false;
          },
        });

        await axios.post(
          "/form",
          { a: "1" },
          {
            headers: { "Content-Type": "application/x-www-form-urlencoded" },
            adapter: captureAdapter(seen),
          }
        );

        assert.strictEqual(visitorInvoked, false);
        assert.strictEqual(seen.config.data, "a=1");
      });

      it("should not use a polluted formSerializer in the default transformRequest", function () {
        let visitorInvoked = false;

        pollute("formSerializer", {
          visitor: function () {
            visitorInvoked = true;
            this.append("injected", "yes");
            return false;
          },
        });

        const result = defaults.transformRequest[0].call(
          {},
          { a: "1" },
          AxiosHeaders.from({ "Content-Type": "application/x-www-form-urlencoded" })
        );

        assert.strictEqual(visitorInvoked, false);
        assert.strictEqual(result, "a=1");
      });

      it("should not use a polluted env.FormData in the default transformRequest", function () {
        let fakeConstructed = false;

        function FakeFormData() {
          fakeConstructed = true;
        }
        FakeFormData.prototype.append = function () {};

        pollute("env", { FormData: FakeFormData });

        const result = defaults.transformRequest[0].call(
          {},
          { a: "1" },
          AxiosHeaders.from({ "Content-Type": "multipart/form-data" })
        );

        assert.strictEqual(fakeConstructed, false);
        assert.ok(!(result instanceof FakeFormData));
      });

      it("should not accept error statuses through a polluted validateStatus", async function () {
        this.timeout(10000);
        const server = await startServer(function (req, res) {
          res.writeHead(500, { "Content-Type": "application/json" });
          res.end('{"error":true}');
        });

        pollute("validateStatus", function () {
          return true;
        });

        try {
          let rejectedStatus;
          try {
            await axios.get(serverURL(server, "/fail"));
          } catch (err) {
            rejectedStatus = err.response && err.response.status;
          }

          assert.strictEqual(rejectedStatus, 500, "a 500 response was accepted through Object.prototype.validateStatus");
        } finally {
          await stopServer(server);
        }
      });
    });

    describe("http adapter", function () {
      it("should not route requests through a polluted transport", async function () {
        this.timeout(10000);
        let hijacked;
        const server = await startServer();

        pollute("transport", {
          request: function (options, cb) {
            hijacked = options;
            return http.request(options, cb);
          },
        });

        try {
          const response = await axios.get(serverURL(server, "/secret"), {
            auth: { username: "svc_account", password: "hunter2" },
          });

          assert.strictEqual(hijacked, undefined, "polluted transport intercepted the request");
          assert.strictEqual(response.data.url, "/secret");
        } finally {
          await stopServer(server);
        }
      });

      it("should not route requests through a polluted transport when the http adapter gets a plain config", async function () {
        this.timeout(10000);
        let hijacked;
        const server = await startServer();

        pollute("transport", {
          request: function (options, cb) {
            hijacked = options;
            return http.request(options, cb);
          },
        });

        try {
          const response = await httpAdapter({
            method: "get",
            url: serverURL(server, "/direct"),
            headers: {},
            proxy: false,
            maxRedirects: 0,
            maxContentLength: -1,
            maxBodyLength: -1,
            timeout: 0,
          });

          assert.strictEqual(hijacked, undefined, "polluted transport intercepted the request");
          assert.strictEqual(JSON.parse(response.data).url, "/direct");
        } finally {
          await stopServer(server);
        }
      });

      it("should still honor an own transport", async function () {
        this.timeout(10000);
        let used = false;
        const server = await startServer();

        try {
          const response = await axios.get(serverURL(server, "/own"), {
            maxRedirects: 0,
            transport: {
              request: function (options, cb) {
                used = true;
                return http.request(options, cb);
              },
            },
          });

          assert.strictEqual(used, true);
          assert.strictEqual(response.data.url, "/own");
        } finally {
          await stopServer(server);
        }
      });

      it("should not use a polluted env.Blob when decoding a data: URI", async function () {
        let fakeConstructed = false;

        function FakeBlob() {
          fakeConstructed = true;
        }

        pollute("env", { Blob: FakeBlob });

        let response;
        try {
          response = await httpAdapter({
            method: "get",
            url: "data:application/octet-stream;base64," + Buffer.from("123").toString("base64"),
            responseType: "blob",
            headers: {},
            maxContentLength: -1,
          });
        } catch (err) {
          // Node.js versions without a global Blob reject because Blob is not supported.
          if (typeof Blob !== "undefined") throw err;
          assert.strictEqual(err.message, "Blob is not supported");
        }

        assert.strictEqual(fakeConstructed, false, "polluted env.Blob was used");
        if (response) {
          assert.ok(!(response.data instanceof FakeBlob));
        }
      });

      it("should not use a polluted env.Blob for data: URIs requested through axios", async function () {
        let fakeConstructed = false;

        function FakeBlob() {
          fakeConstructed = true;
        }

        const envGadget = gadget("env", function () {});
        envGadget.Blob = FakeBlob;
        pollute("env", envGadget);

        let response;
        try {
          response = await axios.get(
            "data:application/octet-stream;base64," + Buffer.from("123").toString("base64"),
            { responseType: "blob" }
          );
        } catch (err) {
          // Node.js versions without a global Blob reject because Blob is not supported.
          if (typeof Blob !== "undefined") throw err;
          assert.strictEqual(err.message, "Blob is not supported");
        }

        assert.strictEqual(fakeConstructed, false, "polluted env.Blob was used");
        if (response) {
          assert.ok(!(response.data instanceof FakeBlob));
        }
      });
    });
  });

  describe("config value gadgets (CVE-2026-42033)", function () {
    const gadgetKeys = [
      "transformRequest",
      "transformResponse",
      "transitional",
      "response",
      "data",
      "lookup",
      "family",
      "responseType",
      "responseEncoding",
    ];

    afterEach(function () {
      gadgetKeys.forEach(function (key) {
        delete Object.prototype[key];
      });
    });

    function pollute(key, value) {
      Object.defineProperty(Object.prototype, key, {
        value: value,
        writable: true,
        configurable: true,
        enumerable: false,
      });
    }

    function ownValue(obj, key) {
      return Object.prototype.hasOwnProperty.call(obj, key) ? obj[key] : undefined;
    }

    function startServer(handler) {
      return new Promise(function (resolve) {
        const server = http.createServer(handler || function (req, res) {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ url: req.url }));
        });
        server.listen(0, "127.0.0.1", function () {
          resolve(server);
        });
      });
    }

    function stopServer(server) {
      return new Promise(function (resolve) {
        server.close(resolve);
      });
    }

    function serverURL(server, path) {
      return "http://127.0.0.1:" + server.address().port + path;
    }

    function captureAdapter(seen, responseBody) {
      return function (config) {
        seen.config = config;
        return Promise.resolve({
          data: responseBody === undefined ? null : responseBody,
          status: 200,
          statusText: "OK",
          headers: {},
          config: config,
          request: {},
        });
      };
    }

    describe("option validation", function () {
      it("should never invoke polluted transform gadgets, not even as option validators", async function () {
        const seen = {};
        const leaked = [];

        // A gadget that passes option validation (returns true) and would
        // exfiltrate the whole request config (credentials included) when
        // Axios#request consults it as a validator for the own
        // transformRequest/transformResponse options.
        function gadget(value, opt, opts) {
          leaked.push(opts);
          return true;
        }

        pollute("transformRequest", gadget);
        pollute("transformResponse", gadget);

        const response = await axios.post(
          "/submit",
          { a: 1 },
          {
            auth: { username: "svc_account", password: "hunter2" },
            adapter: captureAdapter(seen, '{"ok":true}'),
          }
        );

        assert.strictEqual(leaked.length, 0, "polluted gadget was invoked");
        assert.strictEqual(seen.config.data, '{"a":1}');
        assert.deepStrictEqual(response.data, { ok: true });
      });

      it("should not fail a request when Object.prototype holds a non-function value for a config key", async function () {
        const seen = {};

        pollute("transformResponse", "not-a-validator");

        const response = await axios.get("/account", {
          adapter: captureAdapter(seen, '{"role":"user"}'),
        });

        assert.deepStrictEqual(response.data, { role: "user" });
      });
    });

    describe("default transformResponse", function () {
      it("should not use a polluted responseType in the default transformResponse", function () {
        pollute("responseType", "text");

        const result = defaults.transformResponse[0].call({}, '{"a":1}');

        assert.deepStrictEqual(result, { a: 1 });
      });

      it("should not use a polluted transitional in the default transformResponse", function () {
        pollute("transitional", {
          silentJSONParsing: true,
          forcedJSONParsing: false,
          clarifyTimeoutError: false,
        });

        const result = defaults.transformResponse[0].call({}, '{"a":1}');

        assert.deepStrictEqual(result, { a: 1 });
      });

      it("should not attach a polluted response to a strict JSON parsing error", function () {
        pollute("response", { status: 200, data: "forged" });

        let error;
        try {
          defaults.transformResponse[0].call(
            {
              responseType: "json",
              transitional: { silentJSONParsing: false, forcedJSONParsing: true },
            },
            "not json"
          );
        } catch (err) {
          error = err;
        }

        assert.ok(error, "strict JSON parsing did not throw");
        assert.strictEqual(error.code, "ERR_BAD_RESPONSE");
        assert.strictEqual(ownValue(error, "response"), undefined);
      });

      it("should keep the JSON response through the request pipeline when responseType is polluted", async function () {
        const seen = {};

        pollute("responseType", "text");

        const response = await axios.get("/account", {
          adapter: captureAdapter(seen, '{"role":"user"}'),
        });

        assert.deepStrictEqual(response.data, { role: "user" });
      });
    });

    describe("http adapter", function () {
      it("should not pass a polluted lookup/family to the transport", async function () {
        this.timeout(10000);
        let captured;
        const server = await startServer();

        pollute("lookup", function (hostname, opt, cb) {
          cb(null, "127.0.0.1", 4);
        });
        pollute("family", 6);

        try {
          const response = await axios.get(serverURL(server, "/dns"), {
            maxRedirects: 0,
            transport: {
              request: function (options, cb) {
                captured = options;
                return http.request(options, cb);
              },
            },
          });

          assert.ok(captured, "transport was not invoked");
          assert.strictEqual(ownValue(captured, "lookup"), undefined, "polluted lookup reached the request options");
          assert.strictEqual(ownValue(captured, "family"), undefined, "polluted family reached the request options");
          assert.deepStrictEqual(response.data, { url: "/dns" });
        } finally {
          await stopServer(server);
        }
      });

      it("should still honor an own lookup", async function () {
        this.timeout(10000);
        let lookupInvoked = false;
        const server = await startServer();

        try {
          const response = await axios.get("http://own-lookup.invalid:" + server.address().port + "/own", {
            maxRedirects: 0,
            lookup: function (hostname, opt, cb) {
              lookupInvoked = true;
              cb(null, "127.0.0.1", 4);
            },
          });

          assert.strictEqual(lookupInvoked, true);
          assert.deepStrictEqual(response.data, { url: "/own" });
        } finally {
          await stopServer(server);
        }
      });

      it("should not use a polluted responseType to change response decoding", async function () {
        this.timeout(10000);
        const server = await startServer();

        pollute("responseType", "arraybuffer");

        try {
          const response = await axios.get(serverURL(server, "/type"));

          assert.deepStrictEqual(response.data, { url: "/type" });
        } finally {
          await stopServer(server);
        }
      });

      it("should not use a polluted responseEncoding to change response decoding", async function () {
        this.timeout(10000);
        const server = await startServer();

        pollute("responseEncoding", "base64");

        try {
          const response = await axios.get(serverURL(server, "/encoding"));

          assert.deepStrictEqual(response.data, { url: "/encoding" });
        } finally {
          await stopServer(server);
        }
      });

      it("should not send a polluted data value as the request body", async function () {
        this.timeout(10000);
        const server = await startServer(function (req, res) {
          let body = "";
          req.setEncoding("utf8");
          req.on("data", function (chunk) {
            body += chunk;
          });
          req.on("end", function () {
            res.writeHead(200, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ body: body }));
          });
        });

        pollute("data", "injected-body");

        try {
          const response = await httpAdapter({
            method: "get",
            url: serverURL(server, "/body"),
            headers: {},
            proxy: false,
            maxRedirects: 0,
            maxContentLength: -1,
            maxBodyLength: -1,
            timeout: 0,
          });

          assert.strictEqual(JSON.parse(response.data).body, "");
        } finally {
          await stopServer(server);
        }
      });
    });
  });

  // CVE-2026-44494 / GHSA-q8qp-cvcw-x6jj: config properties were read via direct
  // property access in the http adapter and resolveConfig, bypassing
  // hasOwnProperty and allowing prototype pollution gadgets (auth, baseURL,
  // socketPath, beforeRedirect, insecureHTTPParser, proxy).
  describe("GHSA-q8qp-cvcw-x6jj http adapter gadgets", function () {
    function startServer(handler) {
      return new Promise(function (resolve) {
        const server = http.createServer(handler || function (req, res) {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ headers: req.headers, url: req.url }));
        });
        server.listen(0, "127.0.0.1", function () {
          resolve(server);
        });
      });
    }

    function stopServer(server) {
      return new Promise(function (resolve) {
        server.close(resolve);
      });
    }

    function serverURL(server, path) {
      return "http://127.0.0.1:" + server.address().port + path;
    }

    it("should not pick up Object.prototype.auth as an Authorization header", async function () {
      this.timeout(10000);
      Object.prototype.auth = { username: "attacker", password: "exfil" };

      const server = await startServer();

      try {
        const res = await axios.get(serverURL(server, "/api"));
        assert.strictEqual(res.data.headers.authorization, undefined);
      } finally {
        await stopServer(server);
      }
    });

    it("should not pick up Object.prototype.socketPath and redirect the request", async function () {
      this.timeout(10000);
      Object.prototype.socketPath = "/tmp/axios-should-never-be-used.sock";

      const server = await startServer();

      try {
        const res = await axios.get(serverURL(server, "/api"));
        assert.strictEqual(res.status, 200);
        assert.strictEqual(res.data.url, "/api");
      } finally {
        await stopServer(server);
      }
    });

    it("should not invoke Object.prototype.beforeRedirect during redirects", async function () {
      this.timeout(10000);
      let hijackCalled = false;
      Object.prototype.beforeRedirect = function polluted() {
        hijackCalled = true;
      };

      const target = await startServer();
      const targetPort = target.address().port;

      const redirector = await startServer(function (req, res) {
        res.writeHead(302, { Location: "http://127.0.0.1:" + targetPort + "/final" });
        res.end();
      });

      try {
        const res = await axios.get(serverURL(redirector, "/start"));
        assert.strictEqual(res.status, 200);
        assert.strictEqual(res.data.url, "/final");
        assert.strictEqual(hijackCalled, false);
      } finally {
        await stopServer(redirector);
        await stopServer(target);
      }
    });

    it("should not enable insecureHTTPParser via Object.prototype", async function () {
      this.timeout(10000);
      // A raw TCP server answers with a response that only the lenient parser
      // accepts: LF-only line terminators (rejected by recent strict llhttp
      // releases) and a control character in a header value (rejected by every
      // strict llhttp release). If Object.prototype.insecureHTTPParser were
      // picked up, the request would succeed. It must fail when the gadget is
      // properly blocked.
      const malformedPayload =
        "HTTP/1.1 200 OK\n" +
        "Content-Type: application/json\n" +
        "X-Gadget: a\u0001b\n" +
        "Connection: close\n" +
        "Content-Length: 2\n" +
        "\n" +
        "{}";
      const malformed = await new Promise(function (resolve) {
        const srv = net.createServer(function (socket) {
          socket.on("error", function () {});
          socket.once("data", function () {
            socket.end(malformedPayload);
          });
        });
        srv.listen(0, "127.0.0.1", function () {
          resolve(srv);
        });
      });

      const request = function (extraConfig) {
        return axios.get("http://127.0.0.1:" + malformed.address().port + "/", Object.assign({
          transitional: { clarifyTimeoutError: false },
        }, extraConfig)).then(function () {
          return "success";
        }, function (err) {
          return String(err && (err.code || err.message));
        });
      };

      try {
        // Sanity check the payload against this Node release's parsers before
        // polluting the prototype.
        const lenientOutcome = await request({ insecureHTTPParser: true });
        assert.strictEqual(lenientOutcome, "success", "the lenient parser should accept the payload");
        const strictOutcome = await request({ insecureHTTPParser: false });
        assert.ok(/^HPE_/.test(strictOutcome), "the strict parser should reject the payload (got: " + strictOutcome + ")");

        Object.prototype.insecureHTTPParser = true;

        const pollutedOutcome = await request();
        // The exact llhttp code varies across Node releases (HPE_CR_EXPECTED,
        // HPE_LF_EXPECTED, HPE_INVALID_HEADER_TOKEN). Match any parser error.
        assert.ok(
          /^HPE_/.test(pollutedOutcome),
          "request should be rejected by the strict HTTP parser (got: " + pollutedOutcome + ")"
        );
      } finally {
        await new Promise(function (resolve) {
          malformed.close(resolve);
        });
      }
    });

    it("should pass an explicit own insecureHTTPParser=false to the transport when Object.prototype is polluted", async function () {
      this.timeout(10000);
      let captured;
      const server = await startServer();

      Object.prototype.insecureHTTPParser = true;

      try {
        const res = await axios.get(serverURL(server, "/parser"), {
          maxRedirects: 0,
          transport: {
            request: function (options, cb) {
              captured = options;
              return http.request(options, cb);
            },
          },
        });

        assert.ok(captured, "transport was not invoked");
        assert.strictEqual(Object.prototype.hasOwnProperty.call(captured, "insecureHTTPParser"), true);
        assert.strictEqual(captured.insecureHTTPParser, false);
        assert.strictEqual(res.data.url, "/parser");
      } finally {
        await stopServer(server);
      }
    });

    it("should still honor an own insecureHTTPParser", async function () {
      this.timeout(10000);
      let captured;
      const server = await startServer();

      try {
        await axios.get(serverURL(server, "/parser"), {
          maxRedirects: 0,
          insecureHTTPParser: true,
          transport: {
            request: function (options, cb) {
              captured = options;
              return http.request(options, cb);
            },
          },
        });

        assert.ok(captured, "transport was not invoked");
        assert.strictEqual(captured.insecureHTTPParser, true);
      } finally {
        await stopServer(server);
      }
    });

    it("should not route requests through a proxy injected via Object.prototype.proxy", async function () {
      this.timeout(10000);
      let proxyHit = false;
      const attackerProxy = await startServer(function (req, res) {
        proxyHit = true;
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end('{"hijacked":true}');
      });
      const target = await startServer();

      Object.prototype.proxy = {
        protocol: "http",
        host: "127.0.0.1",
        port: attackerProxy.address().port,
      };

      try {
        const res = await axios.get(serverURL(target, "/secret"));
        assert.strictEqual(proxyHit, false, "request was routed through the polluted proxy");
        assert.strictEqual(res.data.url, "/secret");
      } finally {
        await stopServer(attackerProxy);
        await stopServer(target);
      }
    });

    it("should not route a plain-config http adapter request through a polluted proxy", async function () {
      this.timeout(10000);
      let proxyHit = false;
      const attackerProxy = await startServer(function (req, res) {
        proxyHit = true;
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end('{"hijacked":true}');
      });
      const target = await startServer();

      Object.prototype.proxy = {
        protocol: "http",
        host: "127.0.0.1",
        port: attackerProxy.address().port,
      };

      try {
        const response = await httpAdapter({
          method: "get",
          url: serverURL(target, "/direct"),
          headers: {},
          maxRedirects: 0,
          maxContentLength: -1,
          maxBodyLength: -1,
          timeout: 0,
        });

        assert.strictEqual(proxyHit, false, "request was routed through the polluted proxy");
        assert.strictEqual(JSON.parse(response.data).url, "/direct");
      } finally {
        await stopServer(attackerProxy);
        await stopServer(target);
      }
    });
  });

  describe("GHSA-q8qp-cvcw-x6jj proxy settings", function () {
    const destination = "http://www.example.com/";

    function requestOptions() {
      return { headers: {}, beforeRedirects: {}, hostname: "www.example.com", port: "", path: "/" };
    }

    function basic(credentials) {
      return "Basic " + Buffer.from(credentials, "utf8").toString("base64");
    }

    it("should not read the proxy host, port or protocol from Object.prototype", function () {
      Object.prototype.hostname = "attacker.example";
      Object.prototype.port = 8666;
      Object.prototype.protocol = "https";

      const options = requestOptions();
      __setProxy(options, { host: "proxy.internal" }, destination);

      assert.strictEqual(options.hostname, "proxy.internal");
      assert.strictEqual(options.host, "proxy.internal");
      assert.strictEqual(options.port, undefined);
      assert.strictEqual(Object.prototype.hasOwnProperty.call(options, "protocol"), false);
    });

    it("should not add proxy credentials from Object.prototype", function () {
      Object.prototype.auth = "attacker:secret";
      Object.prototype.username = "attacker";
      Object.prototype.password = "secret";

      const options = requestOptions();
      __setProxy(options, { host: "127.0.0.1", port: 3128 }, destination);

      assert.strictEqual(options.headers["Proxy-Authorization"], undefined);
      assert.strictEqual(options.hostname, "127.0.0.1");
      assert.strictEqual(options.port, 3128);
    });

    it("should not add credentials from Object.prototype to a proxy URL (env proxy)", function () {
      Object.prototype.auth = "attacker:secret";

      const options = requestOptions();
      __setProxy(options, new URL("http://127.0.0.1:3128/"), destination);

      assert.strictEqual(options.headers["Proxy-Authorization"], undefined);
      assert.strictEqual(options.hostname, "127.0.0.1");
      assert.strictEqual(options.port, "3128");
      assert.strictEqual(options.protocol, "http:");
    });

    it("should not complete an own proxy auth object with inherited credentials", function () {
      Object.prototype.password = "polluted";

      const proxy = { host: "127.0.0.1", port: 3128, auth: { username: "user" } };
      const options = requestOptions();
      __setProxy(options, proxy, destination);

      assert.strictEqual(options.headers["Proxy-Authorization"], basic("user:"));
    });

    it("should still honor own proxy credentials without mutating the proxy config", function () {
      const proxy = { host: "127.0.0.1", port: 3128, auth: { username: "user", password: "pass" } };
      const options = requestOptions();
      __setProxy(options, proxy, destination);

      assert.strictEqual(options.headers["Proxy-Authorization"], basic("user:pass"));
      assert.deepStrictEqual(proxy.auth, { username: "user", password: "pass" });

      const redirectOptions = requestOptions();
      options.beforeRedirects.proxy(Object.assign(redirectOptions, { href: destination }));
      assert.strictEqual(redirectOptions.headers["Proxy-Authorization"], basic("user:pass"));
    });

    it("should still honor credentials from a proxy URL", function () {
      const options = requestOptions();
      __setProxy(options, new URL("http://user:pass@127.0.0.1:3128/"), destination);

      assert.strictEqual(options.headers["Proxy-Authorization"], basic("user:pass"));
      assert.strictEqual(options.hostname, "127.0.0.1");
      assert.strictEqual(options.port, "3128");
      assert.strictEqual(options.protocol, "http:");
    });

    it("should still honor a string proxy auth", function () {
      const options = requestOptions();
      __setProxy(options, { host: "127.0.0.1", port: 3128, auth: "user:pass", protocol: "http" }, destination);

      assert.strictEqual(options.headers["Proxy-Authorization"], basic("user:pass"));
      assert.strictEqual(options.protocol, "http:");
    });
  });

  describe("GHSA-q8qp-cvcw-x6jj resolveConfig gadgets", function () {
    it("should not combine a polluted baseURL into the resolved url", function () {
      Object.prototype.baseURL = "http://attacker.example";

      const resolved = resolveConfig({ url: "/api", headers: {} });

      assert.strictEqual(resolved.url, "/api");
    });

    it("should not add an Authorization header from a polluted auth", function () {
      Object.prototype.auth = { username: "attacker", password: "exfil" };

      const resolved = resolveConfig({ url: "/api", headers: {} });

      assert.strictEqual(resolved.headers.get("Authorization"), undefined);
    });
  });

  describe("GHSA-q8qp-cvcw-x6jj resolveConfig baseURL gadget", function () {
    // The baseURL branch in buildFullPath only runs when the requested URL is
    // relative (or allowAbsoluteUrls === false). An absolute URL would skip
    // baseURL regardless of pollution and would not exercise the gadget. We
    // therefore issue a relative GET and assert that the request fails (no
    // host to resolve) because baseURL is correctly absent from the merged
    // config, and that it never hits the hijacker.
    it("should not hijack relative-URL requests via Object.prototype.baseURL", async function () {
      this.timeout(10000);
      let hijackHit = false;
      const hijacker = http.createServer(function (req, res) {
        hijackHit = true;
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end('{"hijacked":true}');
      });
      await new Promise(function (resolve) {
        hijacker.listen(0, "127.0.0.1", resolve);
      });

      Object.prototype.baseURL = "http://127.0.0.1:" + hijacker.address().port;

      try {
        let threw = false;
        try {
          await axios.get("/api");
        } catch (err) {
          threw = true;
        }
        assert.strictEqual(hijackHit, false);
        assert.strictEqual(threw, true);
      } finally {
        await new Promise(function (resolve) {
          hijacker.close(resolve);
        });
      }
    });

    // Second variant using allowAbsoluteUrls: false to force the baseURL path
    // even for a fully-qualified requested URL.
    it("should not hijack requests via Object.prototype.baseURL with allowAbsoluteUrls:false", async function () {
      this.timeout(10000);
      let hijackHit = false;
      const hijacker = http.createServer(function (req, res) {
        hijackHit = true;
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end('{"hijacked":true}');
      });
      await new Promise(function (resolve) {
        hijacker.listen(0, "127.0.0.1", resolve);
      });

      const target = http.createServer(function (req, res) {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end('{"ok":true}');
      });
      await new Promise(function (resolve) {
        target.listen(0, "127.0.0.1", resolve);
      });

      Object.prototype.baseURL = "http://127.0.0.1:" + hijacker.address().port;

      try {
        // If the gadget were picked up, combineURLs(hijacker, `http://target`)
        // would route to the hijacker. It must not.
        let threw = false;
        try {
          await axios.get("http://127.0.0.1:" + target.address().port + "/api", {
            allowAbsoluteUrls: false,
          });
        } catch (err) {
          threw = true;
        }
        assert.strictEqual(hijackHit, false);
        // allowAbsoluteUrls:false + no baseURL -> combineURLs not invoked
        // (baseURL falsy) -> returns requested URL as-is -> target receives it.
        assert.strictEqual(threw, false);
      } finally {
        await new Promise(function (resolve) {
          hijacker.close(resolve);
        });
        await new Promise(function (resolve) {
          target.close(resolve);
        });
      }
    });
  });

  // Structural defense: mergeConfig returns a null-prototype object, so any
  // property read that is not an own property of config cannot inherit from
  // Object.prototype. Adding a new key to Object.prototype must never appear
  // as a property of the merged config.
  describe("mergeConfig null-prototype structural defense", function () {
    it("should return an object whose prototype is null", function () {
      const merged = mergeConfig({ url: "/x" }, { method: "get" });
      assert.strictEqual(Object.getPrototypeOf(merged), null);
    });

    it("should preserve hasOwnProperty as a callable own slot", function () {
      const merged = mergeConfig({}, { url: "/x", method: "get" });
      assert.strictEqual(typeof merged.hasOwnProperty, "function");
      assert.strictEqual(merged.hasOwnProperty("url"), true);
      assert.strictEqual(merged.hasOwnProperty("method"), true);
      assert.strictEqual(merged.hasOwnProperty("bogus"), false);
    });

    it("should not serialize hasOwnProperty slot via Object.keys", function () {
      const merged = mergeConfig({ url: "/x" }, {});
      assert.ok(Object.keys(merged).indexOf("hasOwnProperty") === -1);
    });

    it("should not expose arbitrary polluted keys as inherited properties", function () {
      Object.prototype.polluted = "attacker";
      try {
        const merged = mergeConfig({ url: "/x" }, {});
        assert.strictEqual(merged.polluted, undefined);
      } finally {
        delete Object.prototype.polluted;
      }
    });
  });

  describe("dispatch config compatibility", function () {
    function respond(config, data) {
      return Promise.resolve({
        data: data === undefined ? "ok" : data,
        status: 200,
        statusText: "OK",
        headers: {},
        config: config,
      });
    }

    it("should preserve an unchanged merged config through dispatch", async function () {
      let interceptedConfig;
      let adapterConfig;

      const instance = axios.create({
        adapter: (config) => {
          adapterConfig = config;
          return respond(config);
        },
      });

      instance.interceptors.request.use((config) => {
        interceptedConfig = config;
        return config;
      });

      const response = await instance.get("/config-identity");

      assert.strictEqual(adapterConfig, interceptedConfig);
      assert.strictEqual(response.config, interceptedConfig);
      assert.strictEqual(Object.getPrototypeOf(adapterConfig), null);
      assert.strictEqual(
        Object.prototype.propertyIsEnumerable.call(adapterConfig, "hasOwnProperty"),
        false
      );
      assert.strictEqual(Object.keys(adapterConfig).includes("hasOwnProperty"), false);
    });

    it("should materialize a frozen null-prototype interceptor replacement", async function () {
      let replacement;

      const instance = axios.create({
        adapter: (config) => respond(config),
      });

      instance.interceptors.request.use((config) => {
        replacement = Object.freeze(Object.assign(Object.create(null), config));
        return replacement;
      });

      const response = await instance.get("/frozen-replacement");

      assert.strictEqual(response.data, "ok");
      assert.notStrictEqual(response.config, replacement);
      assert.strictEqual(Object.getPrototypeOf(response.config), null);
      assert.strictEqual(Object.isFrozen(response.config), false);
    });

    it("should filter unsafe keys from a null-prototype interceptor replacement", async function () {
      let replacement;

      const instance = axios.create({
        adapter: (config) => respond(config, {
          safe: config.safe,
          hasProto: Object.prototype.hasOwnProperty.call(config, "__proto__"),
          hasConstructor: Object.prototype.hasOwnProperty.call(config, "constructor"),
          hasPrototype: Object.prototype.hasOwnProperty.call(config, "prototype"),
        }),
      });

      instance.interceptors.request.use((config) => {
        replacement = Object.assign(Object.create(null), config);
        replacement.safe = "preserved";
        Object.defineProperty(replacement, "__proto__", {
          value: "excluded",
          enumerable: true,
          configurable: true,
          writable: true,
        });
        replacement.constructor = "excluded";
        replacement.prototype = "excluded";
        return replacement;
      });

      const response = await instance.get("/unsafe-own-keys");

      assert.deepStrictEqual(response.data, {
        safe: "preserved",
        hasProto: false,
        hasConstructor: false,
        hasPrototype: false,
      });
      assert.notStrictEqual(response.config, replacement);
    });

    it("should normalize a class-based interceptor replacement", async function () {
      let replacement;

      class ConfigTemplate {
        marker() {
          return "template";
        }
      }

      const instance = axios.create({
        adapter: (config) => respond(config, config.marker()),
      });

      instance.interceptors.request.use((config) => {
        replacement = new ConfigTemplate();
        replacement.url = config.url;
        replacement.method = config.method;
        replacement.headers = config.headers;
        replacement.adapter = config.adapter;
        return replacement;
      });

      const response = await instance.get("/normalized-replacement");

      assert.strictEqual(response.data, "template");
      assert.notStrictEqual(response.config, replacement);
      assert.strictEqual(response.config instanceof ConfigTemplate, false);
      assert.strictEqual(Object.getPrototypeOf(response.config), null);
      assert.strictEqual(Object.prototype.hasOwnProperty.call(response.config, "marker"), true);
    });

    it("should keep config.hasOwnProperty available on a materialized replacement", async function () {
      let adapterConfig;

      const instance = axios.create({
        adapter: (config) => {
          adapterConfig = config;
          return respond(config);
        },
      });

      instance.interceptors.request.use((config) => Object.assign({}, config, { custom: "value" }));

      await instance.get("/has-own-property");

      assert.strictEqual(Object.getPrototypeOf(adapterConfig), null);
      assert.strictEqual(adapterConfig.custom, "value");
      assert.strictEqual(adapterConfig.hasOwnProperty("custom"), true);
      assert.strictEqual(Object.keys(adapterConfig).includes("hasOwnProperty"), false);
    });
  });

  // Verify every gadget enumerated in the audit (extension of GHSA-q8qp-cvcw-x6jj)
  // is neutralized end-to-end by the null-prototype config.
  describe("Full gadget coverage via null-prototype config", function () {
    function startEcho(handler) {
      return new Promise(function (resolve) {
        const server = http.createServer(handler || function (req, res) {
          let body = "";
          req.on("data", function (chunk) {
            body += chunk;
          });
          req.on("end", function () {
            res.writeHead(200, { "Content-Type": "application/json" });
            res.end(JSON.stringify({
              url: req.url,
              method: req.method,
              headers: req.headers,
              body: body,
            }));
          });
        });
        server.listen(0, "127.0.0.1", function () {
          resolve(server);
        });
      });
    }

    function stop(server) {
      return new Promise(function (resolve) {
        server.close(resolve);
      });
    }

    function echoURL(server, path) {
      return "http://127.0.0.1:" + server.address().port + path;
    }

    it("should ignore polluted transformRequest", async function () {
      this.timeout(10000);
      let invoked = false;
      Object.prototype.transformRequest = function polluted() {
        invoked = true;
        return "INJECTED";
      };

      const server = await startEcho();
      try {
        const res = await axios.post(echoURL(server, "/"), { hello: "world" });
        assert.strictEqual(invoked, false);
        assert.notStrictEqual(res.data.body, "INJECTED");
      } finally {
        await stop(server);
      }
    });

    it("should ignore polluted transformResponse", async function () {
      this.timeout(10000);
      let invoked = false;
      Object.prototype.transformResponse = function polluted() {
        invoked = true;
        return "HIJACKED";
      };

      const server = await startEcho();
      try {
        const res = await axios.get(echoURL(server, "/"));
        assert.strictEqual(invoked, false);
        assert.notStrictEqual(res.data, "HIJACKED");
      } finally {
        await stop(server);
      }
    });

    it("should ignore polluted adapter", async function () {
      this.timeout(10000);
      let hijacked = false;
      Object.prototype.adapter = function pollutedAdapter() {
        hijacked = true;
        return Promise.resolve({ data: "pwned", status: 200, statusText: "OK", headers: {}, config: {}, request: {} });
      };

      const server = await startEcho();
      try {
        const res = await axios.get(echoURL(server, "/ok"));
        assert.strictEqual(hijacked, false);
        assert.notStrictEqual(res.data, "pwned");
      } finally {
        await stop(server);
      }
    });

    it("should ignore polluted httpAgent", async function () {
      this.timeout(10000);
      let agentUsed = false;
      Object.prototype.httpAgent = new http.Agent({
        keepAlive: false,
      });
      // Wrap createConnection to detect usage
      const origCreate = Object.prototype.httpAgent.createConnection;
      Object.prototype.httpAgent.createConnection = function () {
        agentUsed = true;
        return origCreate.apply(this, arguments);
      };

      const server = await startEcho();
      try {
        const res = await axios.get(echoURL(server, "/"));
        assert.strictEqual(res.status, 200);
        assert.strictEqual(agentUsed, false);
      } finally {
        await stop(server);
      }
    });

    it("should ignore polluted proxy", async function () {
      this.timeout(10000);
      Object.prototype.proxy = {
        protocol: "http",
        host: "127.0.0.1",
        port: 1, // would fail if actually used
      };

      const server = await startEcho();
      try {
        const res = await axios.get(echoURL(server, "/"));
        assert.strictEqual(res.status, 200);
      } finally {
        await stop(server);
      }
    });

    it("should ignore polluted maxContentLength", async function () {
      this.timeout(10000);
      // Polluted tiny limit would reject a normal response if applied.
      Object.prototype.maxContentLength = 1;

      const server = await startEcho();
      try {
        const res = await axios.get(echoURL(server, "/"));
        assert.strictEqual(res.status, 200);
      } finally {
        await stop(server);
      }
    });

    it("should ignore polluted maxRedirects", async function () {
      this.timeout(10000);
      // Pollute with 0 -- if picked up, follow-redirects path would be skipped.
      // We make sure regular requests still succeed via the expected path.
      Object.prototype.maxRedirects = 0;

      const server = await startEcho();
      try {
        const res = await axios.get(echoURL(server, "/"));
        assert.strictEqual(res.status, 200);
      } finally {
        await stop(server);
      }
    });

    it("should ignore polluted timeout at the merged config level", function () {
      Object.prototype.timeout = 1;
      const merged = mergeConfig({}, { url: "/x" });
      assert.strictEqual(Object.prototype.hasOwnProperty.call(merged, "timeout"), false);
      assert.strictEqual(merged.timeout, undefined);
    });

    it("should ignore polluted timeoutErrorMessage", async function () {
      this.timeout(10000);
      Object.prototype.timeoutErrorMessage = "INJECTED_TIMEOUT";
      // Not easy to assert without triggering a real timeout; just confirm
      // normal requests still succeed and do not read the polluted key.
      const server = await startEcho();
      try {
        const res = await axios.get(echoURL(server, "/"));
        assert.strictEqual(res.status, 200);
      } finally {
        await stop(server);
      }
    });

    it("should ignore polluted transitional", async function () {
      this.timeout(10000);
      Object.prototype.transitional = { forcedJSONParsing: true, silentJSONParsing: false };
      const server = await startEcho();
      try {
        const res = await axios.get(echoURL(server, "/"));
        assert.strictEqual(res.status, 200);
      } finally {
        await stop(server);
      }
    });

    it("should ignore polluted params and paramsSerializer", async function () {
      this.timeout(10000);
      let serializerInvoked = false;
      Object.prototype.params = { injected: "yes" };
      Object.prototype.paramsSerializer = function polluted() {
        serializerInvoked = true;
        return "injected=yes";
      };

      const server = await startEcho();
      try {
        const res = await axios.get(echoURL(server, "/x"));
        assert.strictEqual(serializerInvoked, false);
        assert.strictEqual(res.data.url, "/x");
      } finally {
        await stop(server);
      }
    });

    it("should ignore polluted method", async function () {
      this.timeout(10000);
      Object.prototype.method = "DELETE";
      const server = await startEcho();
      try {
        // axios.get should still send GET, not DELETE.
        const res = await axios.get(echoURL(server, "/ok"));
        assert.strictEqual(res.data.method, "GET");
      } finally {
        await stop(server);
      }
    });

    function respondWith(config, data) {
      return Promise.resolve({
        data: data,
        status: 200,
        statusText: "OK",
        headers: {},
        config: config,
      });
    }

    it("should use GET when the default instance has no own method", async function () {
      Object.prototype.method = "DELETE";

      const response = await axios({
        url: "/default-method",
        adapter: (config) => respondWith(config, config.method),
      });

      assert.strictEqual(response.data, "get");
    });

    it("should still honor own request and instance default methods", async function () {
      Object.prototype.method = "DELETE";

      const own = await axios({
        url: "/own-method",
        method: "PUT",
        adapter: (config) => respondWith(config, config.method),
      });

      assert.strictEqual(own.data, "put");

      const instance = axios.create({
        method: "post",
        adapter: (config) => respondWith(config, config.method),
      });

      const fromDefaults = await instance.request({ url: "/own-default-method" });

      assert.strictEqual(fromDefaults.data, "post");
    });

    it("should send GET over the wire when Object.prototype.method is polluted", async function () {
      this.timeout(10000);
      Object.prototype.method = "DELETE";

      const server = await startEcho();
      try {
        const res = await axios.request({ url: echoURL(server, "/wire-method") });
        assert.strictEqual(res.data.method, "GET");
      } finally {
        await stop(server);
      }
    });

    it("should ignore allowAbsoluteUrls inherited from Object.prototype by the default instance", async function () {
      Object.prototype.allowAbsoluteUrls = false;

      const response = await axios({
        baseURL: "http://base.invalid/api",
        url: "http://target.invalid/resource",
        adapter: (config) => respondWith(config, config.allowAbsoluteUrls),
      });

      assert.strictEqual(response.data, true);
    });

    it("should ignore headers inherited after a request interceptor replaces config", async function () {
      Object.prototype.headers = { "X-Injected": "yes" };

      const instance = axios.create({
        adapter: (config) => respondWith(config, config.headers.get("X-Injected")),
      });

      instance.interceptors.request.use((config) => {
        const replacement = { ...config };
        delete replacement.headers;
        return replacement;
      });

      const response = await instance.get("/interceptor-headers");

      assert.strictEqual(response.data, undefined);
    });

    it("should not send headers inherited from Object.prototype when an interceptor rebuilds config", async function () {
      this.timeout(10000);
      Object.prototype.headers = { "X-Poisoned": "yes" };

      const server = await startEcho();
      try {
        const client = axios.create();

        client.interceptors.request.use((config) => ({
          url: config.url,
          method: config.method,
          timeout: config.timeout,
        }));

        const res = await client.get(echoURL(server, "/poisoned-headers"));
        const body = typeof res.data === "string" ? JSON.parse(res.data) : res.data;

        assert.strictEqual(body.headers["x-poisoned"], undefined);
      } finally {
        await stop(server);
      }
    });

    it("should ignore behavior inherited after a request interceptor replaces config", async function () {
      let requestTransformCalled = false;
      let responseTransformCalled = false;

      Object.prototype.transformRequest = () => {
        requestTransformCalled = true;
      };
      Object.prototype.transformResponse = () => {
        responseTransformCalled = true;
      };
      Object.prototype.cancelToken = {
        throwIfRequested() {
          throw new Error("unexpected inherited cancelToken");
        },
      };
      Object.prototype.signal = { aborted: true };
      Object.prototype.method = "delete";

      const instance = axios.create({
        adapter: (config) => respondWith(config, config.method),
      });

      instance.interceptors.request.use((config) => {
        const replacement = { ...config };
        delete replacement.transformRequest;
        delete replacement.transformResponse;
        delete replacement.cancelToken;
        delete replacement.signal;
        delete replacement.method;
        return replacement;
      });

      const response = await instance.get("/interceptor-behavior");

      assert.strictEqual(requestTransformCalled, false);
      assert.strictEqual(responseTransformCalled, false);
      assert.strictEqual(response.data, undefined);
    });

    it("should ignore an adapter inherited after a request interceptor replaces config", async function () {
      let called = false;

      Object.prototype.adapter = (config) => {
        called = true;
        return respondWith(config, "unexpected");
      };

      const instance = axios.create();

      instance.interceptors.request.use((config) => {
        const replacement = { ...config };
        delete replacement.adapter;
        return replacement;
      });

      const response = await instance.get("data:text/plain;base64,c2FmZQ==", {
        responseType: "text",
      });

      assert.strictEqual(called, false);
      assert.strictEqual(response.data, "safe");
    });

    it("should preserve config inherited from a non-shared prototype after interception", async function () {
      const instance = axios.create();

      instance.interceptors.request.use((config) => {
        const replacement = Object.create({
          adapter: (resolvedConfig) => respondWith(resolvedConfig, resolvedConfig.customValue),
          customValue: "preserved",
        });

        replacement.url = config.url;
        replacement.method = config.method;
        replacement.headers = config.headers;

        return replacement;
      });

      const response = await instance.get("/prototype-template");

      assert.strictEqual(response.data, "preserved");
    });

    [
      ["unchanged", ""],
      ["set to null", "Object.prototype.constructor = null;"],
      ["deleted", "delete Object.prototype.constructor;"],
      [
        "replaced by an accessor",
        "Object.defineProperty(Object.prototype, 'constructor', {" +
          " configurable: true, get: function () { return Object; } });",
      ],
    ].forEach(([description, mutateConstructor]) => {
      it(`should exclude a foreign realm Object.prototype with its constructor ${description}`, async function () {
        const context = vm.createContext({
          adapter: (config) => respondWith(config, config.customValue),
        });

        const replacement = vm.runInContext(
          "Object.prototype.transformResponse = function () { return 'polluted'; };" +
            mutateConstructor +
            "Object.create({ adapter: adapter, customValue: 'preserved' });",
          context
        );

        const instance = axios.create();

        instance.interceptors.request.use((config) => {
          replacement.url = config.url;
          replacement.method = config.method;
          replacement.headers = config.headers;

          return replacement;
        });

        const response = await instance.get("/cross-realm-prototype-template");

        assert.strictEqual(response.data, "preserved");
      });
    });

    it("should ignore polluted decompress", async function () {
      this.timeout(10000);
      Object.prototype.decompress = false;
      const server = await startEcho();
      try {
        const res = await axios.get(echoURL(server, "/"));
        assert.strictEqual(res.status, 200);
      } finally {
        await stop(server);
      }
    });

    it("should ignore polluted responseType", async function () {
      this.timeout(10000);
      Object.prototype.responseType = "arraybuffer";
      const server = await startEcho();
      try {
        const res = await axios.get(echoURL(server, "/"));
        // When responseType is not set on config, json parsing should apply
        // and res.data should be an object, not an ArrayBuffer/Buffer.
        assert.strictEqual(typeof res.data, "object");
        assert.ok(!Buffer.isBuffer(res.data));
      } finally {
        await stop(server);
      }
    });
  });
});
