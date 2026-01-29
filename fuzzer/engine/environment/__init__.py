#!/usr/bin/env python3
# -*- coding: utf-8 -*-

class FuzzingEnvironment:
    def __init__(self, **kwargs) -> None:
        self.nr_of_transactions = 0
        self.unique_individuals = set()
        self.code_coverage = set()
        self.children_code_coverage = dict()
        self.previous_code_coverage_length = 0

        self.visited_branches = dict()
        

        self.memoized_fitness = dict()
        self.memoized_storage = dict()
        self.memoized_symbolic_execution = dict()

        self.individual_branches = dict()

        self.data_dependencies = dict()
        self.dep_data = dict()
        self.example_tx = dict()
        self.revert_tx = 0

        self.__dict__.update(kwargs)
    
    def addinfo(self,unvisited_branches,jumpi_analyzer,fit_info=None):
        #保存未访问的分支
        self.unvisited_branches = unvisited_branches
        self.txdata2dis = dict()
        self.fit_info = fit_info
        self.fit_tx2dis_res = dict()
        self.tx2influ = dict()
        self.symbolic_execution_count=0
        self.errors_list = []
        self.vul_bran_weight = {}
        self.jumpi_analyzer = jumpi_analyzer
        self.errorsdic = {}
        self.key_var = {}
        self.require_key_fun = []
        self.snapshot = {}
        return self
    
    def add_snapshot(self,state_name,require_index,snapshot):
        if state_name not in self.snapshot:
            self.snapshot[state_name] = {}
        self.snapshot[state_name][require_index] = {
            "snapshot":snapshot
        }
        # return self
    
    def get_snapshot(self,keylist):
        state_name,require_index = keylist
        if state_name in self.snapshot and require_index[0] in self.snapshot[state_name]:
            return self.snapshot[state_name][require_index[0]]["snapshot"]
        else:
            return None
        # return self.snapshot[state_name][require_index[0]]["snapshot"]
    
    def select_maxweight_snapshot(self):
        sn = None
        inde = 0
        weight = 0 
        for state_name in self.snapshot:
            for index in range(len(self.snapshot[state_name])):
                if not sn:
                    sn = state_name
                    inde = index
                    weight = self.key_var[state_name][index][2]
                else:
                    if self.key_var[state_name][index][2] > weight:
                        sn = state_name
                        inde = index
                        weight = self.key_var[state_name][index][2]
        
        return sn, inde


    def remove_snapshot(self,state_name,require_index):
        del self.snapshot[state_name][require_index]