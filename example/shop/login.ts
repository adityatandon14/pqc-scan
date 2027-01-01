import { SignJWT } from "jose";

export async function login(res, user, privateKey) {
  const accessToken = await new SignJWT({ sub: user.id }).setProtectedHeader({ alg: "RS256" }).sign(privateKey);
  res.cookie("session", accessToken, { httpOnly: true, secure: true });
}
