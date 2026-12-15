"use strict";

import assert from "assert";
import http from "http";
import axios from "../../../index.js";
import utils from "../../../lib/utils.js";
import mergeConfig from "../../../lib/core/mergeConfig.js";
import AxiosHeaders from "../../../lib/core/AxiosHeaders.js";
import defaults from "../../../lib/defaults/index.js";
import httpAdapter from "../../../lib/adapters/http.js";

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
});
