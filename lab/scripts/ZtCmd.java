package cic.cs.unb.ca.ifm;
// Minimal command-line driver (same logic as the tool's Cmd.readPcapFile, without GUI/Tika deps).
import cic.cs.unb.ca.jnetpcap.*;
import cic.cs.unb.ca.jnetpcap.worker.FlowGenListener;
import org.jnetpcap.PcapClosedException;
import java.io.*;
public class ZtCmd {
    public static void main(String[] args) throws Exception {
        long flowTimeout = 120000000L, activityTimeout = 5000000L;   // tool defaults
        String in = args[0], out = args[1];
        final PrintWriter pw = new PrintWriter(new BufferedWriter(new FileWriter(out)));
        pw.println(FlowFeature.getHeader());
        FlowGenerator flowGen = new FlowGenerator(true, flowTimeout, activityTimeout);
        flowGen.addFlowListener(new FlowGenListener() {
            public void onFlowGenerated(BasicFlow flow) { pw.println(flow.dumpFlowBasedFeaturesEx()); }
        });
        PacketReader reader = new PacketReader(in, true, false);
        long nTotal = 0, nValid = 0;
        while (true) {
            try {
                BasicPacketInfo p = reader.nextPacket(); nTotal++;
                if (p != null) { flowGen.addPacket(p); nValid++; }
            } catch (PcapClosedException e) { break; }
        }
        // flush flows still open at end of capture (same as tool: dumpLabeledCurrentFlow appends them)
        pw.flush(); pw.close();
        flowGen.dumpLabeledCurrentFlow(out, FlowFeature.getHeader());
        System.out.println(in + " packets=" + nTotal + " valid=" + nValid);
    }
}
