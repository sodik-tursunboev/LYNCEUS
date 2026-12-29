using System.IO.Pipes;
using System.Security.Principal;
using Lynceus.Ipc;
using Lynceus.NativeHost;

namespace Lynceus.Agent.Tests;

/// <summary>Deep review of the pipe between the browser's helper and the agent.</summary>
public sealed class ReviewIpcTests
{
    [Theory]
    [InlineData("")]
    [InlineData("AbC")]
    public void A_secret_file_cut_short_by_a_crash_is_replaced_and_does_not_stop_the_agent_for_good(string left)
    {
        using var dir = new TestDir();
        File.WriteAllText(Endpoints.SecretPath(dir.Path), left);
        var secret = Endpoints.LoadOrCreateSecret(dir.Path);
        Assert.True(secret.Length >= 40);
        Assert.Equal(secret, Endpoints.ReadSecret(Endpoints.SecretPath(dir.Path)));
        Assert.Equal(secret, Endpoints.LoadOrCreateSecret(dir.Path)); // and then it stays
        Assert.Equal([Endpoints.SecretPath(dir.Path)], Directory.GetFiles(dir.Path));
    }

    [WindowsFact]
    public void A_secret_file_that_cannot_be_read_just_now_is_not_replaced()
    {
        using var dir = new TestDir();
        var secret = Endpoints.LoadOrCreateSecret(dir.Path);
        using (new FileStream(Endpoints.SecretPath(dir.Path), FileMode.Open, FileAccess.Read, FileShare.None))
        {
            Assert.Throws<InvalidDataException>(() => Endpoints.LoadOrCreateSecret(dir.Path));
        }

        Assert.Equal(secret, Endpoints.LoadOrCreateSecret(dir.Path));
    }

    /// <summary>
    /// "DataDir" in agent.json moves the agent's files. The browser's helper never reads agent.json, so a secret
    /// kept there was one it could not find, and the extension never reached the agent.
    /// </summary>
    [Fact]
    public void The_agent_keeps_the_pipe_secret_where_the_native_host_looks()
    {
        var agent = File.ReadAllText(Path.Combine(TestPaths.Agent, "Lynceus.Agent", "AgentService.cs"));
        var host = File.ReadAllText(Path.Combine(TestPaths.Agent, "Lynceus.NativeHost", "Program.cs"));
        Assert.Contains("Endpoints.LoadOrCreateSecret(AgentConfig.DefaultDataDir)", agent, StringComparison.Ordinal);
        Assert.Contains("var dataDir = Endpoints.DataDir();", host, StringComparison.Ordinal);
        Assert.Equal(Endpoints.DataDir(), AgentConfig.DefaultDataDir);
    }

    /// <summary>A program that took the pipe's name must not be able to act as whoever runs the browser.</summary>
    [WindowsFact]
    public async Task A_program_answering_on_the_pipe_cannot_impersonate_the_browser_user()
    {
        var name = "lynceus-test-" + Guid.NewGuid().ToString("N");
        await using var squatter = new NamedPipeServerStream(name, PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
        var connecting = Connector.ConnectAsync(name, AgentRig.Secret, CancellationToken.None);
        await squatter.WaitForConnectionAsync();
        Assert.NotNull(await FrameIO.ReadAsync(squatter, CancellationToken.None));
        Assert.Equal(TokenImpersonationLevel.None, WindowsIdentity.GetCurrent().ImpersonationLevel); // also loads what is needed before impersonating
        TokenImpersonationLevel? level = null;
        squatter.RunAsClient(() => level = WindowsIdentity.GetCurrent().ImpersonationLevel);
        Assert.Equal(TokenImpersonationLevel.Identification, level);
        await squatter.DisposeAsync();
        await connecting;
    }
}
