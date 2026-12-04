import { reactive } from "vue";
import { request_json } from "./api.js";
export const session = reactive({ user: null, checked: false });
export async function refresh_session() {
  const response = await request_json("GET", "/api/auth/me");
  session.user = response.user || null;
  session.checked = true;
}
export function clear_session() {
  session.user = null;
  session.checked = true;
}
