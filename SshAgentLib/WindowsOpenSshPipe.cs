// SPDX-License-Identifier: MIT
// Copyright (c) 2017,2022-2023 David Lechner <david@lechnology.com>

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Threading;
using System.Threading.Tasks;

using ConnectionHandler = System.Action<System.IO.Stream, System.Diagnostics.Process>;

namespace dlech.SshAgentLib
{
    /// <summary>
    /// A named pipe server for Windows OpenSSH.
    /// </summary>
    public sealed class WindowsOpenSshPipe : IDisposable
    {
        private const string agentPipeId = "openssh-ssh-agent";
        private const int bufferSize = 5 * 1024; // 5 KiB
        private const int errorNoData = unchecked((int)0x800700E8); // HRESULT for ERROR_NO_DATA

        private readonly CancellationTokenSource cancelSource;
        private readonly List<Task> listenerTasks = new List<Task>();

        /// <summary>
        /// Creates a new Windows OpenSSH Agent pipe.
        /// </summary>
        /// <param name="connectionHandler">
        /// A callback for handling client connections.
        /// </param>
        /// <exception cref="PageantRunningException">
        /// Thrown if the pipe file path is already in use.
        /// </exception>
        public WindowsOpenSshPipe(ConnectionHandler connectionHandler)
        {
            if (File.Exists($"//./pipe/{agentPipeId}"))
            {
                throw new PageantRunningException();
            }

            cancelSource = new CancellationTokenSource();
            listenerTasks.Add(RunListenerAsync(connectionHandler, cancelSource.Token));
            Debug.WriteLine("Started new Windows OpenSSH Pipe");
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetNamedPipeClientProcessId(
            IntPtr Pipe,
            out uint ClientProcessId
        );

        private async Task RunListenerAsync(
            ConnectionHandler connectionHandler,
            CancellationToken cancellationToken
        )
        {
            var security = new PipeSecurity();

            // Limit access to the current user. This also has the effect
            // of allowing non-elevated processes to access the agent when
            // it is running as an elevated process.
            security.AddAccessRule(
                new PipeAccessRule(
                    WindowsIdentity.GetCurrent().User,
                    PipeAccessRights.ReadWrite | PipeAccessRights.CreateNewInstance,
                    AccessControlType.Allow
                )
            );

            NamedPipeServerStream createServer() =>
                new NamedPipeServerStream(
                    agentPipeId,
                    PipeDirection.InOut,
                    NamedPipeServerStream.MaxAllowedServerInstances,
                    PipeTransmissionMode.Byte,
                    PipeOptions.WriteThrough | PipeOptions.Asynchronous,
                    bufferSize,
                    bufferSize,
                    security
                );

            var server = createServer();

            try
            {
                while (true)
                {
                    try
                    {
                        await server
                            .WaitForConnectionAsync(cancellationToken)
                            .ConfigureAwait(false);
                        break;
                    }
                    catch (IOException ex) when (ex.HResult == errorNoData)
                    {
                        // A client connected and disconnected again before we
                        // started waiting. This instance can't be reused, so
                        // replace it. The new one is created first so that the
                        // pipe never ceases to exist.
                        Debug.WriteLine("Windows OpenSSH Pipe client left before it was accepted");
                        var oldServer = server;
                        server = createServer();
                        oldServer.Dispose();
                    }
                }

                Debug.WriteLine("Received Windows OpenSSH Pipe client connection");

                lock (listenerTasks)
                {
                    if (!cancellationToken.IsCancellationRequested)
                    {
                        // start a new listener for the next connection
                        listenerTasks.Add(RunListenerAsync(connectionHandler, cancellationToken));
                    }
                }

                if (
                    !GetNamedPipeClientProcessId(
                        server.SafePipeHandle.DangerousGetHandle(),
                        out var clientPid
                    )
                )
                {
                    throw new IOException(
                        "Failed to get client PID",
                        Marshal.GetHRForLastWin32Error()
                    );
                }

                try
                {
                    var proc = Process.GetProcessById((int)clientPid);

                    using (cancellationToken.Register(() => server.Disconnect()))
                    {
                        await Task.Run(() => connectionHandler(server, proc), cancellationToken)
                            .ConfigureAwait(false);
                    }
                }
                catch (ArgumentException)
                {
                    // The SSH client process is gone! Nothing we can do ...
                    Debug.WriteLine($"OpenSSH pipe client already exited (PID: {clientPid})");
                }
            }
            finally
            {
                server.Dispose();
            }
        }

        public void Dispose()
        {
            lock (listenerTasks)
            {
                // allow multiple calls to dispose
                if (listenerTasks.Count == 0)
                {
                    return;
                }

                cancelSource.Cancel();

                foreach (var task in listenerTasks)
                {
                    try
                    {
                        task.Wait();
                    }
                    catch (AggregateException)
                    {
                        // expected since we just canceled the task
                    }
                }

                listenerTasks.Clear();
            }

            Debug.WriteLine("Stopped Windows OpenSSH Pipe");
        }
    }
}
