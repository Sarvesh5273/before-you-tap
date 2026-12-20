import baseConfig from "../app/vite.config.ts";

const appPort = process.env.BYT_APP_PORT ?? "3001";
const server = {
  ...baseConfig.server,
  port: Number(process.env.BYT_WEB_PORT ?? "5173"),
  strictPort: true,
  proxy: {
    "/api": `http://127.0.0.1:${appPort}`,
  },
};

export default {
  ...baseConfig,
  server,
};
