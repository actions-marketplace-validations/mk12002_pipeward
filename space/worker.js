// Runs the released pipeward package in the visitor's browser (Python compiled to WebAssembly).
// This worker downloads Python and the package, and never uploads anything.
// Bump PIPEWARD on each release; tests/test_space.py checks it.
import { loadPyodide } from "https://cdn.jsdelivr.net/pyodide/v314.0.8/full/pyodide.mjs";

const PIPEWARD = "0.3.0";
// Pipeward needs ruamel.yaml 0.18. Its optional compiled part has no browser build, and it works without.
// So both are named here and installed without looking up dependencies.
const RUAMEL = "0.18.17";

async function start() {
  const py = await loadPyodide();
  await py.loadPackage("micropip");
  const packages = [`ruamel.yaml==${RUAMEL}`, `pipeward==${PIPEWARD}`];
  await py.pyimport("micropip").install.callKwargs(packages, { deps: false });
  const source = await fetch(new URL("./pipeward_demo.py", import.meta.url));
  if (!source.ok) throw new Error(`pipeward_demo.py: HTTP ${source.status}`);
  py.FS.writeFile("/home/pyodide/pipeward_demo.py", await source.text());
  const demo = py.pyimport("pipeward_demo");
  postMessage({ type: "ready" });
  return demo;
}

const ready = start();
ready.catch((error) => postMessage({ type: "failed", error: String(error) }));

onmessage = async ({ data: { id, text, kind } }) => {
  try {
    postMessage({ type: "result", id, ...JSON.parse((await ready).scan_text(text, kind)) });
  } catch (error) {
    postMessage({ type: "result", id, error: String(error) });
  }
};
