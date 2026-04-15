import { io } from "socket.io-client";
const socket = io("http://localhost:3001");
socket.on("connect", () => {
    console.log("Connected!");
});
socket.on("packet-in", (p) => {
    console.log("Got packet!", p);
});
