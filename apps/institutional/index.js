// Expo entrypoint (resolved via `package.json`'s `main`, AC: iOS mobile
// wiring). Registers the RN root component; the app's rendering logic
// itself lives in `src/App.tsx`, never here.

import { registerRootComponent } from "expo";

import App from "./src/App";

registerRootComponent(App);
