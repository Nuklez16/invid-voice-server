import { render } from "preact";
import { App } from "./App";
import "./tokens.css";
import "./panel.css";

render(<App />, document.getElementById("app")!);
