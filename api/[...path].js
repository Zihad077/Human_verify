import { handleApi } from "../src/handler.js";

export default async function vercelHandler(req, res) {
  return handleApi(req, res);
}
