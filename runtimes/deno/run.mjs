// Runs the scenario compiled for GOOS=js GOARCH=wasm under Deno, where Go's net/http
// sends requests through fetch(), as it does in browsers and fetch-based Wasm hosts.
//
//   deno run --allow-read --allow-net --allow-env run.mjs <wasm_exec.js> <scenario.wasm>
//
// The scenario's settings are passed through as its environment.
const [wasmExec, wasmPath] = Deno.args;
await import(new URL(wasmExec, `file://${Deno.cwd()}/`).href);

const go = new globalThis.Go();
go.argv = ['scenario'];
go.env = Object.fromEntries(
  ['PROOFAGE_BASE_URL', 'PROOFAGE_API_KEY', 'PROOFAGE_SECRET_KEY', 'SCENARIO_TARGET']
    .map((k) => [k, Deno.env.get(k) ?? '']),
);
let exitCode = 0;
go.exit = (code) => {
  exitCode = code;
};

const { instance } = await WebAssembly.instantiate(await Deno.readFile(wasmPath), go.importObject);
await go.run(instance);
Deno.exit(exitCode);
