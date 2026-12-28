import { definePluginApp } from "@get-bb/plugin-sdk/app";
import { RedlinePanel } from "./ui/panel";

export default definePluginApp((app) => {
  app.slots.navPanel({
    id: "redline",
    title: "Redline",
    icon: "Shield",
    path: "redline",
    component: RedlinePanel,
  });
});
