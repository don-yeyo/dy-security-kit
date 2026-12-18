import React from 'react';
import { createLoginScreen } from './loginScreenFactory.mjs';

export const LoginScreen = createLoginScreen(React.createElement);
export { createLoginScreen };
export default LoginScreen;
